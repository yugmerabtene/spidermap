#include "spidermap/output.h"
#include "spidermap/push.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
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

static void make_test_host(sp_host_result_t *host, const char *ip,
                           uint16_t port, sp_port_state_t state)
{
    memset(host, 0, sizeof(*host));
    host->addr.family = AF_INET;
    inet_pton(AF_INET, ip, &host->addr.sa.v4.sin_addr);
    host->state = SP_HOST_UP;
    host->is_up = true;
    snprintf(host->hostname, sizeof(host->hostname), "test.local");
    snprintf(host->os_name, sizeof(host->os_name), "Linux 5.4");
    snprintf(host->os_vendor, sizeof(host->os_vendor), "Linux");
    host->os_accuracy = 95.0f;

    host->ports = calloc(1, sizeof(sp_port_result_t));
    host->port_count = 1;
    host->port_capacity = 1;

    host->ports[0].port = port;
    host->ports[0].proto = SP_PROTO_TCP;
    host->ports[0].state = state;
    snprintf(host->ports[0].service, sizeof(host->ports[0].service), "http");
    snprintf(host->ports[0].product, sizeof(host->ports[0].product), "nginx");
    snprintf(host->ports[0].version, sizeof(host->ports[0].version), "1.18.0");
    snprintf(host->ports[0].banner, sizeof(host->ports[0].banner),
             "Server: nginx/1.18.0");
    host->ports[0].confidence = 0.9f;
    host->ports[0].ttl = 64;
}

static void free_test_host(sp_host_result_t *host)
{
    free(host->ports);
    host->ports = NULL;
    host->port_count = 0;
}

static void make_test_result(sp_scan_result_t *result, sp_host_result_t *host)
{
    memset(result, 0, sizeof(*result));
    result->hosts = host;
    result->host_count = 1;
    result->host_capacity = 1;
    result->start_time = 1700000000;
    result->end_time = 1700000060;
    result->packets_sent = 1000;
    result->packets_received = 500;
    result->avg_pps = 16.67;
    result->scan_type = SP_SCAN_SYN;
    snprintf(result->scanner_version, sizeof(result->scanner_version), "%s",
             SP_VERSION_STRING);
    snprintf(result->command_line, sizeof(result->command_line),
             "spidermap 192.168.1.1");
}

static void test_output_create_destroy(void)
{
    printf("[test_output_create_destroy]\n");

    sp_output_writer_t *out = NULL;
    sp_err_t err = sp_output_create(&out, SP_OUT_JSON, "/tmp/test_sp.json");
    TEST_ASSERT(err == SP_OK, "create JSON output should succeed");
    TEST_ASSERT(out != NULL, "output writer should not be NULL");
    sp_output_destroy(out);

    err = sp_output_create(&out, SP_OUT_XML, "/tmp/test_sp.xml");
    TEST_ASSERT(err == SP_OK, "create XML output should succeed");
    sp_output_destroy(out);

    err = sp_output_create(&out, SP_OUT_CSV, "/tmp/test_sp.csv");
    TEST_ASSERT(err == SP_OK, "create CSV output should succeed");
    sp_output_destroy(out);

    err = sp_output_create(&out, SP_OUT_TEXT, "/tmp/test_sp.txt");
    TEST_ASSERT(err == SP_OK, "create TEXT output should succeed");
    sp_output_destroy(out);

    err = sp_output_create(&out, SP_OUT_NDJSON, "/tmp/test_sp.ndjson");
    TEST_ASSERT(err == SP_OK, "create NDJSON output should succeed");
    sp_output_destroy(out);

    err = sp_output_create(NULL, SP_OUT_JSON, "/tmp/test.json");
    TEST_ASSERT(err == SP_ERR_INVAL, "null out should return INVAL");

    err = sp_output_create(&out, SP_OUT_JSON, NULL);
    TEST_ASSERT(err == SP_ERR_INVAL, "null path should return INVAL");
}

static void test_output_create_fp(void)
{
    printf("[test_output_create_fp]\n");

    FILE *fp = tmpfile();
    TEST_ASSERT(fp != NULL, "tmpfile should succeed");

    sp_output_writer_t *out = NULL;
    sp_err_t err = sp_output_create_fp(&out, SP_OUT_JSON, fp);
    TEST_ASSERT(err == SP_OK, "create FP output should succeed");
    TEST_ASSERT(out != NULL, "output should not be NULL");

    sp_output_destroy(out);
    fclose(fp);

    err = sp_output_create_fp(NULL, SP_OUT_JSON, fp);
    TEST_ASSERT(err == SP_ERR_INVAL, "null out should return INVAL");
}

static void test_json_output(void)
{
    printf("[test_json_output]\n");

    sp_host_result_t host;
    make_test_host(&host, "192.168.1.1", 80, SP_PORT_OPEN);

    sp_scan_result_t result;
    make_test_result(&result, &host);

    FILE *fp = tmpfile();
    TEST_ASSERT(fp != NULL, "tmpfile should succeed");

    sp_output_writer_t *out = NULL;
    sp_err_t err = sp_output_create_fp(&out, SP_OUT_JSON, fp);
    TEST_ASSERT(err == SP_OK, "create JSON FP output should succeed");

    err = sp_output_write_result(out, &result);
    TEST_ASSERT(err == SP_OK, "write JSON result should succeed");

    err = sp_output_flush(out);
    TEST_ASSERT(err == SP_OK, "flush should succeed");

    long size = ftell(fp);
    TEST_ASSERT(size > 0, "JSON output should have content");

    rewind(fp);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    TEST_ASSERT(strstr(buf, "\"scanner\"") != NULL, "JSON should contain scanner");
    TEST_ASSERT(strstr(buf, "\"hosts\"") != NULL, "JSON should contain hosts");
    TEST_ASSERT(strstr(buf, "192.168.1.1") != NULL, "JSON should contain IP");
    TEST_ASSERT(strstr(buf, "\"port\": 80") != NULL, "JSON should contain port");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host);
}

static void test_json_compact(void)
{
    printf("[test_json_compact]\n");

    sp_host_result_t host;
    make_test_host(&host, "10.0.0.1", 443, SP_PORT_OPEN);

    sp_scan_result_t result;
    make_test_result(&result, &host);

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_JSON, fp);
    sp_output_set_json_style(out, SP_JSON_COMPACT);

    sp_output_write_result(out, &result);
    sp_output_flush(out);

    rewind(fp);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';

    TEST_ASSERT(strchr(buf, '\n') == NULL || strchr(buf, '\n') == buf + n - 1,
                "compact JSON should have no newlines (except trailing)");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host);
}

static void test_xml_output(void)
{
    printf("[test_xml_output]\n");

    sp_host_result_t host;
    make_test_host(&host, "192.168.1.100", 22, SP_PORT_OPEN);

    sp_scan_result_t result;
    make_test_result(&result, &host);

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_XML, fp);

    sp_err_t err = sp_output_write_result(out, &result);
    TEST_ASSERT(err == SP_OK, "write XML result should succeed");

    rewind(fp);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';

    TEST_ASSERT(strstr(buf, "<?xml") != NULL, "XML should have declaration");
    TEST_ASSERT(strstr(buf, "<!DOCTYPE") != NULL, "XML should have DTD");
    TEST_ASSERT(strstr(buf, "<spidermapscan") != NULL, "XML should have root");
    TEST_ASSERT(strstr(buf, "<host") != NULL, "XML should have host");
    TEST_ASSERT(strstr(buf, "<port") != NULL, "XML should have port");
    TEST_ASSERT(strstr(buf, "<service") != NULL, "XML should have service");
    TEST_ASSERT(strstr(buf, "<![CDATA[") != NULL, "XML should have CDATA");
    TEST_ASSERT(strstr(buf, "</spidermapscan>") != NULL, "XML should close root");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host);
}

static void test_csv_output(void)
{
    printf("[test_csv_output]\n");

    sp_host_result_t host;
    make_test_host(&host, "172.16.0.1", 8080, SP_PORT_OPEN);

    sp_scan_result_t result;
    make_test_result(&result, &host);

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_CSV, fp);

    sp_err_t err = sp_output_write_result(out, &result);
    TEST_ASSERT(err == SP_OK, "write CSV result should succeed");

    rewind(fp);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';

    TEST_ASSERT(strstr(buf, "ip,hostname,port,protocol,state,service,product,version")
                != NULL, "CSV should have header");
    TEST_ASSERT(strstr(buf, "172.16.0.1") != NULL, "CSV should have IP");
    TEST_ASSERT(strstr(buf, "8080") != NULL, "CSV should have port");
    TEST_ASSERT(strstr(buf, "open") != NULL, "CSV should have state");
    TEST_ASSERT(strstr(buf, "http") != NULL, "CSV should have service");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host);
}

static void test_text_output(void)
{
    printf("[test_text_output]\n");

    sp_host_result_t host;
    make_test_host(&host, "10.10.10.1", 3306, SP_PORT_OPEN);

    sp_scan_result_t result;
    make_test_result(&result, &host);

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_TEXT, fp);
    sp_output_set_color(out, false);

    sp_err_t err = sp_output_write_result(out, &result);
    TEST_ASSERT(err == SP_OK, "write TEXT result should succeed");

    rewind(fp);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';

    TEST_ASSERT(strstr(buf, "SpiderMap") != NULL, "TEXT should have title");
    TEST_ASSERT(strstr(buf, "10.10.10.1") != NULL, "TEXT should have IP");
    TEST_ASSERT(strstr(buf, "3306") != NULL, "TEXT should have port");
    TEST_ASSERT(strstr(buf, "open") != NULL, "TEXT should have state");
    TEST_ASSERT(strstr(buf, "Scan Summary") != NULL, "TEXT should have summary");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host);
}

static void test_ndjson_output(void)
{
    printf("[test_ndjson_output]\n");

    sp_host_result_t host;
    make_test_host(&host, "192.168.0.50", 25, SP_PORT_FILTERED);

    sp_scan_result_t result;
    make_test_result(&result, &host);

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_NDJSON, fp);

    sp_err_t err = sp_output_write_host(out, &host);
    TEST_ASSERT(err == SP_OK, "write NDJSON host should succeed");

    err = sp_output_ndjson_write_scan(out, &result);
    TEST_ASSERT(err == SP_OK, "write NDJSON scan should succeed");

    rewind(fp);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';

    TEST_ASSERT(strstr(buf, "{\"type\":\"host\"") != NULL,
                "NDJSON should have host line");
    TEST_ASSERT(strstr(buf, "{\"type\":\"scan\"") != NULL,
                "NDJSON should have scan line");
    TEST_ASSERT(strstr(buf, "192.168.0.50") != NULL,
                "NDJSON should have IP");

    int lines = 0;
    for (size_t i = 0; i < n; i++) {
        if (buf[i] == '\n') lines++;
    }
    TEST_ASSERT(lines == 2, "NDJSON should have exactly 2 lines");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host);
}

static void test_null_safety(void)
{
    printf("[test_null_safety]\n");

    TEST_ASSERT(sp_output_write_header(NULL, NULL) == SP_ERR_INVAL,
                "null header should return INVAL");
    TEST_ASSERT(sp_output_write_host(NULL, NULL) == SP_ERR_INVAL,
                "null host should return INVAL");
    TEST_ASSERT(sp_output_write_footer(NULL, NULL) == SP_ERR_INVAL,
                "null footer should return INVAL");
    TEST_ASSERT(sp_output_write_result(NULL, NULL) == SP_ERR_INVAL,
                "null result should return INVAL");
    TEST_ASSERT(sp_output_flush(NULL) == SP_ERR_INVAL,
                "null flush should return INVAL");

    sp_output_destroy(NULL);

    sp_output_writer_t *out = NULL;
    sp_scan_result_t result;
    memset(&result, 0, sizeof(result));
    sp_host_result_t host;
    memset(&host, 0, sizeof(host));

    sp_output_create_fp(&out, SP_OUT_JSON, tmpfile());
    TEST_ASSERT(sp_output_write_header(out, NULL) == SP_ERR_INVAL,
                "null result in header should return INVAL");
    TEST_ASSERT(sp_output_write_host(out, NULL) == SP_ERR_INVAL,
                "null host in write should return INVAL");
    sp_output_destroy(out);
}

static void test_push_create_destroy(void)
{
    printf("[test_push_create_destroy]\n");

    sp_push_client_t *client = NULL;

    sp_err_t err = sp_push_create(&client, SP_PUSH_WEBSOCKET);
    TEST_ASSERT(err == SP_OK, "create websocket push should succeed");
    TEST_ASSERT(client != NULL, "client should not be NULL");
    sp_push_destroy(client);

    err = sp_push_create(&client, SP_PUSH_HTTP);
    TEST_ASSERT(err == SP_OK, "create HTTP push should succeed");
    sp_push_destroy(client);

    err = sp_push_create(&client, SP_PUSH_TCP);
    TEST_ASSERT(err == SP_OK, "create TCP push should succeed");
    sp_push_destroy(client);

    err = sp_push_create(&client, SP_PUSH_WEBHOOK);
    TEST_ASSERT(err == SP_OK, "create webhook push should succeed");
    sp_push_destroy(client);

    err = sp_push_create(NULL, SP_PUSH_HTTP);
    TEST_ASSERT(err == SP_ERR_INVAL, "null client should return INVAL");

    sp_push_destroy(NULL);
}

static void test_push_configure(void)
{
    printf("[test_push_configure]\n");

    sp_push_client_t *client = NULL;
    sp_push_create(&client, SP_PUSH_HTTP);

    sp_err_t err = sp_push_configure_http(client, "http://example.com/api",
                                          5000, 3);
    TEST_ASSERT(err == SP_OK, "configure HTTP should succeed");

    err = sp_push_add_header(client, "Authorization", "Bearer token123");
    TEST_ASSERT(err == SP_OK, "add header should succeed");

    err = sp_push_add_header(client, "X-Custom", "value");
    TEST_ASSERT(err == SP_OK, "add second header should succeed");

    sp_push_destroy(client);

    sp_push_create(&client, SP_PUSH_TCP);
    err = sp_push_configure_tcp(client, "127.0.0.1", 9090);
    TEST_ASSERT(err == SP_OK, "configure TCP should succeed");
    sp_push_destroy(client);

    sp_push_create(&client, SP_PUSH_WEBHOOK);
    err = sp_push_configure_webhook(client, SP_WEBHOOK_SLACK,
                                    "https://hooks.slack.com/test");
    TEST_ASSERT(err == SP_OK, "configure webhook should succeed");
    sp_push_destroy(client);
}

static void test_ws_encode_decode(void)
{
    printf("[test_ws_encode_decode]\n");

    uint8_t frame[256];
    size_t frame_len = sizeof(frame);
    const char *msg = "hello";

    sp_err_t err = sp_ws_encode_frame(frame, &frame_len, SP_WS_OPCODE_TEXT,
                                      (const uint8_t *)msg, strlen(msg), false);
    TEST_ASSERT(err == SP_OK, "encode frame should succeed");
    TEST_ASSERT(frame_len == 2 + strlen(msg), "frame should be 7 bytes");
    TEST_ASSERT((frame[0] & 0x0F) == SP_WS_OPCODE_TEXT, "opcode should be TEXT");
    TEST_ASSERT((frame[0] & 0x80) != 0, "FIN bit should be set");

    uint8_t opcode = 0;
    uint8_t payload[256];
    size_t payload_len = sizeof(payload);
    size_t consumed = 0;

    err = sp_ws_decode_frame(frame, frame_len, &opcode, payload,
                             &payload_len, &consumed);
    TEST_ASSERT(err == SP_OK, "decode frame should succeed");
    TEST_ASSERT(opcode == SP_WS_OPCODE_TEXT, "decoded opcode should be TEXT");
    TEST_ASSERT(payload_len == strlen(msg), "decoded len should match");
    TEST_ASSERT(memcmp(payload, msg, payload_len) == 0, "decoded payload match");
    TEST_ASSERT(consumed == frame_len, "consumed should equal frame_len");
}

static void test_ws_encode_masked(void)
{
    printf("[test_ws_encode_masked]\n");

    uint8_t frame[256];
    size_t frame_len = sizeof(frame);
    const char *msg = "test";

    sp_err_t err = sp_ws_encode_frame(frame, &frame_len, SP_WS_OPCODE_TEXT,
                                      (const uint8_t *)msg, strlen(msg), true);
    TEST_ASSERT(err == SP_OK, "encode masked frame should succeed");
    TEST_ASSERT(frame_len == 2 + 4 + strlen(msg), "masked frame should be 10");
    TEST_ASSERT((frame[1] & 0x80) != 0, "mask bit should be set");
}

static void test_ws_encode_large(void)
{
    printf("[test_ws_encode_large]\n");

    uint8_t frame[4096];
    size_t frame_len = sizeof(frame);
    uint8_t payload[300];
    memset(payload, 'A', sizeof(payload));

    sp_err_t err = sp_ws_encode_frame(frame, &frame_len, SP_WS_OPCODE_BIN,
                                      payload, sizeof(payload), false);
    TEST_ASSERT(err == SP_OK, "encode large frame should succeed");
    TEST_ASSERT(frame[1] == 126, "126 indicates extended 16-bit length");

    uint8_t opcode = 0;
    uint8_t decoded[4096];
    size_t decoded_len = sizeof(decoded);
    size_t consumed = 0;

    err = sp_ws_decode_frame(frame, frame_len, &opcode, decoded,
                             &decoded_len, &consumed);
    TEST_ASSERT(err == SP_OK, "decode large frame should succeed");
    TEST_ASSERT(decoded_len == sizeof(payload), "decoded len should match");
    TEST_ASSERT(opcode == SP_WS_OPCODE_BIN, "opcode should be BINARY");
}

static void test_webhook_format_slack(void)
{
    printf("[test_webhook_format_slack]\n");

    sp_webhook_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.type = SP_WEBHOOK_SLACK;
    snprintf(cfg.url, sizeof(cfg.url), "https://hooks.slack.com/test");

    sp_host_result_t host;
    make_test_host(&host, "10.0.0.1", 80, SP_PORT_OPEN);

    char buf[4096];
    size_t buf_len = sizeof(buf);

    sp_err_t err = sp_webhook_format_payload(&cfg, &host, buf, &buf_len);
    TEST_ASSERT(err == SP_OK, "format slack payload should succeed");
    TEST_ASSERT(strstr(buf, "\"text\"") != NULL, "slack should have text");
    TEST_ASSERT(strstr(buf, "SpiderMap") != NULL, "slack should have title");
    TEST_ASSERT(strstr(buf, "10.0.0.1") != NULL, "slack should have IP");

    free_test_host(&host);
}

static void test_webhook_format_discord(void)
{
    printf("[test_webhook_format_discord]\n");

    sp_webhook_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.type = SP_WEBHOOK_DISCORD;

    sp_host_result_t host;
    make_test_host(&host, "10.0.0.2", 443, SP_PORT_OPEN);

    char buf[4096];
    size_t buf_len = sizeof(buf);

    sp_err_t err = sp_webhook_format_payload(&cfg, &host, buf, &buf_len);
    TEST_ASSERT(err == SP_OK, "format discord payload should succeed");
    TEST_ASSERT(strstr(buf, "\"content\"") != NULL, "discord should have content");

    free_test_host(&host);
}

static void test_webhook_format_telegram(void)
{
    printf("[test_webhook_format_telegram]\n");

    sp_webhook_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.type = SP_WEBHOOK_TELEGRAM;

    sp_host_result_t host;
    make_test_host(&host, "10.0.0.3", 22, SP_PORT_OPEN);

    char buf[4096];
    size_t buf_len = sizeof(buf);

    sp_err_t err = sp_webhook_format_payload(&cfg, &host, buf, &buf_len);
    TEST_ASSERT(err == SP_OK, "format telegram payload should succeed");
    TEST_ASSERT(strstr(buf, "\"text\"") != NULL, "telegram should have text");
    TEST_ASSERT(strstr(buf, "parse_mode") != NULL, "telegram should have parse_mode");

    free_test_host(&host);
}

static void test_webhook_format_custom(void)
{
    printf("[test_webhook_format_custom]\n");

    sp_webhook_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.type = SP_WEBHOOK_CUSTOM;
    snprintf(cfg.template, sizeof(cfg.template),
             "Host ${ip} is ${state} with ${ports} ports");

    sp_host_result_t host;
    make_test_host(&host, "10.0.0.4", 80, SP_PORT_OPEN);

    char buf[4096];
    size_t buf_len = sizeof(buf);

    sp_err_t err = sp_webhook_format_payload(&cfg, &host, buf, &buf_len);
    TEST_ASSERT(err == SP_OK, "format custom payload should succeed");
    TEST_ASSERT(strstr(buf, "10.0.0.4") != NULL, "custom should have IP");
    TEST_ASSERT(strstr(buf, "up") != NULL, "custom should have state");

    free_test_host(&host);
}

static void test_http_build_request(void)
{
    printf("[test_http_build_request]\n");

    sp_http_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.host, sizeof(cfg.host), "example.com");
    snprintf(cfg.path, sizeof(cfg.path), "/api/v1/results");
    snprintf(cfg.headers[0].key, sizeof(cfg.headers[0].key), "Content-Type");
    snprintf(cfg.headers[0].value, sizeof(cfg.headers[0].value),
             "application/json");
    cfg.header_count = 1;

    char buf[2048];
    size_t buf_len = sizeof(buf);
    const char *body = "{\"test\": true}";

    sp_err_t err = sp_http_build_request(buf, &buf_len, "POST", &cfg,
                                         body, strlen(body));
    TEST_ASSERT(err == SP_OK, "build request should succeed");
    TEST_ASSERT(strstr(buf, "POST /api/v1/results HTTP/1.1") != NULL,
                "request should have method and path");
    TEST_ASSERT(strstr(buf, "Host: example.com") != NULL,
                "request should have host");
    TEST_ASSERT(strstr(buf, "Content-Type: application/json") != NULL,
                "request should have content-type");
    TEST_ASSERT(strstr(buf, "Content-Length:") != NULL,
                "request should have content-length");
    TEST_ASSERT(strstr(buf, body) != NULL, "request should have body");
}

static void test_http_parse_status(void)
{
    printf("[test_http_parse_status]\n");

    int status = 0;
    sp_err_t err = sp_http_parse_status("HTTP/1.1 200 OK\r\n", &status);
    TEST_ASSERT(err == SP_OK, "parse 200 should succeed");
    TEST_ASSERT(status == 200, "status should be 200");

    err = sp_http_parse_status("HTTP/1.1 404 Not Found\r\n", &status);
    TEST_ASSERT(err == SP_OK, "parse 404 should succeed");
    TEST_ASSERT(status == 404, "status should be 404");

    err = sp_http_parse_status("HTTP/2 500 Internal Server Error\r\n", &status);
    TEST_ASSERT(err == SP_OK, "parse 500 should succeed");
    TEST_ASSERT(status == 500, "status should be 500");

    err = sp_http_parse_status("garbage", &status);
    TEST_ASSERT(err == SP_ERR_IO, "parse garbage should fail");

    err = sp_http_parse_status(NULL, &status);
    TEST_ASSERT(err == SP_ERR_INVAL, "null resp should return INVAL");
}

static void test_streaming_json(void)
{
    printf("[test_streaming_json]\n");

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_JSON, fp);

    sp_scan_result_t header_result;
    memset(&header_result, 0, sizeof(header_result));
    header_result.start_time = 1700000000;
    header_result.scan_type = SP_SCAN_SYN;
    snprintf(header_result.scanner_version,
             sizeof(header_result.scanner_version), "%s", SP_VERSION_STRING);

    sp_err_t err = sp_output_write_header(out, &header_result);
    TEST_ASSERT(err == SP_OK, "streaming header should succeed");

    sp_host_result_t host1;
    make_test_host(&host1, "10.0.0.1", 80, SP_PORT_OPEN);
    err = sp_output_write_host(out, &host1);
    TEST_ASSERT(err == SP_OK, "streaming host1 should succeed");

    sp_host_result_t host2;
    make_test_host(&host2, "10.0.0.2", 443, SP_PORT_FILTERED);
    err = sp_output_write_host(out, &host2);
    TEST_ASSERT(err == SP_OK, "streaming host2 should succeed");

    sp_scan_result_t footer_result;
    memset(&footer_result, 0, sizeof(footer_result));
    footer_result.end_time = 1700000060;
    footer_result.host_count = 2;
    footer_result.packets_sent = 500;
    footer_result.packets_received = 250;

    err = sp_output_write_footer(out, &footer_result);
    TEST_ASSERT(err == SP_OK, "streaming footer should succeed");

    sp_output_flush(out);

    rewind(fp);
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';

    TEST_ASSERT(strstr(buf, "10.0.0.1") != NULL, "streaming should have host1");
    TEST_ASSERT(strstr(buf, "10.0.0.2") != NULL, "streaming should have host2");

    sp_output_destroy(out);
    fclose(fp);
    free_test_host(&host1);
    free_test_host(&host2);
}

static void test_output_set_options(void)
{
    printf("[test_output_set_options]\n");

    FILE *fp = tmpfile();
    sp_output_writer_t *out = NULL;
    sp_output_create_fp(&out, SP_OUT_JSON, fp);

    sp_err_t err = sp_output_set_json_style(out, SP_JSON_COMPACT);
    TEST_ASSERT(err == SP_OK, "set json style should succeed");

    err = sp_output_set_color(out, true);
    TEST_ASSERT(err == SP_OK, "set color should succeed");

    err = sp_output_set_json_style(NULL, SP_JSON_COMPACT);
    TEST_ASSERT(err == SP_ERR_INVAL, "null set style should return INVAL");

    sp_output_destroy(out);
    fclose(fp);
}

int main(void)
{
    printf("=== SpiderMap Output/Push Unit Tests ===\n\n");

    test_output_create_destroy();
    test_output_create_fp();
    test_json_output();
    test_json_compact();
    test_xml_output();
    test_csv_output();
    test_text_output();
    test_ndjson_output();
    test_null_safety();
    test_push_create_destroy();
    test_push_configure();
    test_ws_encode_decode();
    test_ws_encode_masked();
    test_ws_encode_large();
    test_webhook_format_slack();
    test_webhook_format_discord();
    test_webhook_format_telegram();
    test_webhook_format_custom();
    test_http_build_request();
    test_http_parse_status();
    test_streaming_json();
    test_output_set_options();

    printf("\n=== Results: %d/%d passed, %d failed ===\n",
           tests_passed, tests_run, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
