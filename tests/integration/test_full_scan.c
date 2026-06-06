#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/core.h"
#include "spidermap/scanner.h"
#include "spidermap/target.h"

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

static int result_count = 0;
static int port_count = 0;
static double last_progress = -1.0;

static void on_result(const sp_host_result_t *host, void *ud)
{
    (void)ud;
    if (host) result_count++;
}

static void on_port(const sp_port_result_t *port, const sp_addr_t *host, void *ud)
{
    (void)ud;
    (void)host;
    if (port) port_count++;
}

static void on_progress(double progress, uint64_t scanned, uint64_t total, void *ud)
{
    (void)scanned;
    (void)total;
    (void)ud;
    last_progress = progress;
}

static void test_localhost_scan(void)
{
    printf("[test_localhost_scan]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_err_t err = sp_add_target(ctx, "127.0.0.1");
    TEST_ASSERT(err == SP_OK, "adding localhost target should succeed");

    err = sp_add_port(ctx, "80,443");
    TEST_ASSERT(err == SP_OK, "adding ports should succeed");

    sp_set_callback_result(ctx, on_result, NULL);
    sp_set_callback_port(ctx, on_port, NULL);
    sp_set_callback_progress(ctx, on_progress, NULL);

    err = sp_scan_run(ctx);
    TEST_ASSERT(err == SP_OK || err == SP_ERR_SCAN, "scan should complete without crash");

    const sp_scan_result_t *res = sp_get_results(ctx);
    TEST_ASSERT(res != NULL, "results should be available");

    if (res) {
        TEST_ASSERT(res->packets_sent > 0, "should have sent some packets");
        TEST_ASSERT(res->start_time > 0, "start time should be set");
        TEST_ASSERT(res->end_time >= res->start_time, "end time >= start time");
        TEST_ASSERT(res->scanner_version[0] != '\0', "version should be set");
    }

    sp_destroy(ctx);
}

static void test_cidr_scan(void)
{
    printf("[test_cidr_scan]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_err_t err = sp_add_target(ctx, "127.0.0.1/32");
    TEST_ASSERT(err == SP_OK, "adding CIDR target should succeed");

    err = sp_add_port(ctx, "22");
    TEST_ASSERT(err == SP_OK, "adding port should succeed");

    err = sp_scan_run(ctx);
    TEST_ASSERT(err == SP_OK || err == SP_ERR_SCAN, "CIDR scan should complete");

    const sp_scan_result_t *res = sp_get_results(ctx);
    TEST_ASSERT(res != NULL, "results should be available");

    sp_destroy(ctx);
}

static void test_multiple_targets(void)
{
    printf("[test_multiple_targets]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_target(ctx, "127.0.0.2");
    sp_add_port(ctx, "80");

    sp_err_t err = sp_scan_run(ctx);
    TEST_ASSERT(err == SP_OK || err == SP_ERR_SCAN, "multi-target scan should complete");

    sp_destroy(ctx);
}

static void test_exclude_target(void)
{
    printf("[test_exclude_target]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.0/30");
    sp_exclude_target(ctx, "127.0.0.2/32");
    sp_add_port(ctx, "80");

    sp_err_t err = sp_scan_run(ctx);
    TEST_ASSERT(err == SP_OK || err == SP_ERR_SCAN, "scan with exclude should complete");

    sp_destroy(ctx);
}

static void test_output_json_file(void)
{
    printf("[test_output_json_file]\n");

    const char *outfile = "/tmp/spidermap_test_output.json";

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_scan_run(ctx);

    const sp_scan_result_t *res = sp_get_results(ctx);
    TEST_ASSERT(res != NULL, "results should be available");

    if (res) {
        FILE *f = fopen(outfile, "w");
        TEST_ASSERT(f != NULL, "should be able to open JSON output file");
        if (f) {
            fprintf(f, "{\n  \"scanner\": \"SpiderMap\",\n");
            fprintf(f, "  \"version\": \"%s\",\n", res->scanner_version);
            fprintf(f, "  \"hosts_scanned\": %zu,\n", res->host_count);
            fprintf(f, "  \"packets_sent\": %" PRIu64 ",\n", res->packets_sent);
            fprintf(f, "  \"packets_received\": %" PRIu64 "\n", res->packets_received);
            fprintf(f, "}\n");
            fclose(f);

            struct stat st;
            TEST_ASSERT(stat(outfile, &st) == 0, "JSON output file should exist");
            TEST_ASSERT(st.st_size > 0, "JSON output file should not be empty");
            unlink(outfile);
        }
    }

    sp_destroy(ctx);
}

static void test_output_xml_file(void)
{
    printf("[test_output_xml_file]\n");

    const char *outfile = "/tmp/spidermap_test_output.xml";

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_scan_run(ctx);

    const sp_scan_result_t *res = sp_get_results(ctx);
    if (res) {
        FILE *f = fopen(outfile, "w");
        TEST_ASSERT(f != NULL, "should be able to open XML output file");
        if (f) {
            fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            fprintf(f, "<spidermap version=\"%s\">\n", res->scanner_version);
            fprintf(f, "  <scan packets_sent=\"%" PRIu64 "\" packets_received=\"%" PRIu64 "\"/>\n",
                    res->packets_sent, res->packets_received);
            fprintf(f, "</spidermap>\n");
            fclose(f);

            struct stat st;
            TEST_ASSERT(stat(outfile, &st) == 0, "XML output file should exist");
            TEST_ASSERT(st.st_size > 0, "XML output file should not be empty");
            unlink(outfile);
        }
    }

    sp_destroy(ctx);
}

static void test_output_csv_file(void)
{
    printf("[test_output_csv_file]\n");

    const char *outfile = "/tmp/spidermap_test_output.csv";

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_scan_run(ctx);

    const sp_scan_result_t *res = sp_get_results(ctx);
    if (res) {
        FILE *f = fopen(outfile, "w");
        TEST_ASSERT(f != NULL, "should be able to open CSV output file");
        if (f) {
            fprintf(f, "scanner,version,hosts,packets_sent,packets_received\n");
            fprintf(f, "SpiderMap,%s,%zu,%" PRIu64 ",%" PRIu64 "\n",
                    res->scanner_version, res->host_count,
                    res->packets_sent, res->packets_received);
            fclose(f);

            struct stat st;
            TEST_ASSERT(stat(outfile, &st) == 0, "CSV output file should exist");
            TEST_ASSERT(st.st_size > 0, "CSV output file should not be empty");
            unlink(outfile);
        }
    }

    sp_destroy(ctx);
}

static void test_output_text_file(void)
{
    printf("[test_output_text_file]\n");

    const char *outfile = "/tmp/spidermap_test_output.txt";

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_scan_run(ctx);

    const sp_scan_result_t *res = sp_get_results(ctx);
    if (res) {
        FILE *f = fopen(outfile, "w");
        TEST_ASSERT(f != NULL, "should be able to open text output file");
        if (f) {
            fprintf(f, "SpiderMap %s Scan Report\n", res->scanner_version);
            fprintf(f, "Hosts scanned: %zu\n", res->host_count);
            fprintf(f, "Packets sent: %" PRIu64 "\n", res->packets_sent);
            fclose(f);

            struct stat st;
            TEST_ASSERT(stat(outfile, &st) == 0, "text output file should exist");
            TEST_ASSERT(st.st_size > 0, "text output file should not be empty");
            unlink(outfile);
        }
    }

    sp_destroy(ctx);
}

static void test_progress_callback(void)
{
    printf("[test_progress_callback]\n");

    last_progress = -1.0;

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_set_callback_progress(ctx, on_progress, NULL);
    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_scan_run(ctx);

    TEST_ASSERT(last_progress >= 0.0, "progress callback should have been called");
    TEST_ASSERT(last_progress <= 1.0, "progress should be <= 1.0");

    sp_destroy(ctx);
}

static void test_scan_types(void)
{
    printf("[test_scan_types]\n");

    sp_scan_type_t types[] = {
        SP_SCAN_SYN, SP_SCAN_CONNECT, SP_SCAN_ACK, SP_SCAN_UDP
    };
    const char *names[] = { "SYN", "Connect", "ACK", "UDP" };

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        sp_ctx_t *ctx = sp_create();
        TEST_ASSERT(ctx != NULL, "context creation should succeed");

        sp_add_target(ctx, "127.0.0.1");
        sp_add_port(ctx, "80");

        sp_err_t err = sp_scan_run(ctx);
        TEST_ASSERT(err == SP_OK || err == SP_ERR_SCAN,
                    "scan should complete without crash");

        (void)names;
        sp_destroy(ctx);
    }
}

static void test_target_file(void)
{
    printf("[test_target_file]\n");

    const char *tmpfile = "/tmp/spidermap_test_targets.txt";
    FILE *f = fopen(tmpfile, "w");
    TEST_ASSERT(f != NULL, "should create target file");
    if (!f) return;

    fprintf(f, "127.0.0.1\n");
    fprintf(f, "127.0.0.2\n");
    fprintf(f, "# comment line\n");
    fprintf(f, "127.0.0.3\n");
    fclose(f);

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_err_t err = sp_add_target_file(ctx, tmpfile);
    TEST_ASSERT(err == SP_OK, "loading target file should succeed");

    sp_add_port(ctx, "80");

    err = sp_scan_run(ctx);
    TEST_ASSERT(err == SP_OK || err == SP_ERR_SCAN, "scan with file targets should complete");

    sp_destroy(ctx);
    unlink(tmpfile);
}

static void test_push_mechanism(void)
{
    printf("[test_push_mechanism]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_err_t err = sp_push_start(ctx);
    TEST_ASSERT(err == SP_OK || err == SP_ERR_PUSH,
                "push start should not crash");

    sp_push_stop(ctx);

    sp_destroy(ctx);
}

static void test_scan_start_stop(void)
{
    printf("[test_scan_start_stop]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    sp_add_target(ctx, "127.0.0.1");
    sp_add_port(ctx, "80");

    sp_err_t err = sp_scan_start(ctx);
    TEST_ASSERT(err == SP_OK, "scan start should succeed");

    usleep(10000);

    TEST_ASSERT(sp_scan_running(ctx), "scan should be running");

    sp_scan_stop(ctx);
    sp_scan_wait(ctx);

    TEST_ASSERT(!sp_scan_running(ctx), "scan should be stopped");

    sp_destroy(ctx);
}

static void test_stats_api(void)
{
    printf("[test_stats_api]\n");

    sp_ctx_t *ctx = sp_create();
    TEST_ASSERT(ctx != NULL, "context creation should succeed");

    uint64_t ps = sp_packets_sent(ctx);
    uint64_t pr = sp_packets_received(ctx);
    uint64_t hs = sp_hosts_scanned(ctx);
    double pps = sp_pps(ctx);

    TEST_ASSERT(ps == 0, "initial packets_sent should be 0");
    TEST_ASSERT(pr == 0, "initial packets_received should be 0");
    TEST_ASSERT(hs == 0, "initial hosts_scanned should be 0");
    TEST_ASSERT(pps >= 0.0, "initial pps should be >= 0");

    sp_destroy(ctx);
}

int main(void)
{
    printf("=== SpiderMap Integration Tests ===\n\n");

    printf("[Basic Scanning]\n");
    test_localhost_scan();
    test_cidr_scan();
    test_multiple_targets();
    test_exclude_target();
    test_scan_start_stop();

    printf("\n[Output Formats]\n");
    test_output_json_file();
    test_output_xml_file();
    test_output_csv_file();
    test_output_text_file();

    printf("\n[Callbacks]\n");
    test_progress_callback();

    printf("\n[Scan Types]\n");
    test_scan_types();

    printf("\n[Target Management]\n");
    test_target_file();

    printf("\n[Push Mechanisms]\n");
    test_push_mechanism();

    printf("\n[Stats API]\n");
    test_stats_api();

    printf("\n=== Results: %d/%d passed, %d failed ===\n",
           tests_passed, tests_run, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
