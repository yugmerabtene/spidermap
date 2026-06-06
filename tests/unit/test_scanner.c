#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <math.h>
#include <unistd.h>

#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/core.h"
#include "spidermap/scanner.h"
#include "spidermap/target.h"
#include "spidermap/engine.h"
#include "spidermap/permutation.h"
#include "internal.h"

static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST %-50s ", #name); \
    fflush(stdout); \
    if (test_##name()) { tests_passed++; printf("[PASS]\n"); } \
    else { tests_failed++; printf("[FAIL]\n"); } \
} while(0)

static int test_create_destroy(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;
    sp_destroy(ctx);
    return 1;
}

static int test_config_default(void) {
    sp_config_t cfg;
    sp_err_t err = sp_config_default(&cfg);
    if (err != SP_OK) return 0;
    if (cfg.scan_type != SP_SCAN_SYN) return 0;
    if (cfg.timing != SP_TIMING_NORMAL) return 0;
    if (cfg.max_retries != 3) return 0;
    if (cfg.num_threads == 0) return 0;
    return 1;
}

static int test_config_validate(void) {
    sp_config_t cfg;
    sp_config_default(&cfg);
    sp_err_t err = sp_config_validate(&cfg);
    if (err != SP_OK) return 0;

    cfg.num_threads = 0;
    err = sp_config_validate(&cfg);
    if (err == SP_OK) return 0;

    sp_config_default(&cfg);
    cfg.shard = true;
    cfg.shard_index = 5;
    cfg.shard_total = 3;
    err = sp_config_validate(&cfg);
    if (err == SP_OK) return 0;

    return 1;
}

static int test_config_timing_templates(void) {
    sp_config_t cfg;
    sp_config_default(&cfg);

    char *argv1[] = {"spidermap", "-T", "0", "127.0.0.1"};
    sp_config_default(&cfg);
    sp_config_parse(&cfg, 4, argv1);
    if (cfg.timing != SP_TIMING_PARANOID) return 0;
    if (cfg.max_rate != 1) return 0;

    char *argv2[] = {"spidermap", "-T", "5", "127.0.0.1"};
    sp_config_default(&cfg);
    sp_config_parse(&cfg, 4, argv2);
    if (cfg.timing != SP_TIMING_INSANE) return 0;
    if (cfg.max_rate != 100000) return 0;

    for (size_t i = 0; i < cfg.target_count; i++) free(cfg.target_list[i]);
    free(cfg.target_list);
    cfg.target_list = NULL;
    cfg.target_count = 0;

    return 1;
}

static int test_target_parse_cidr(void) {
    uint32_t start, end;
    sp_err_t err = sp_target_parse_cidr("192.168.1.0/24", &start, &end);
    if (err != SP_OK) return 0;
    if (start != sp_ip_make(192, 168, 1, 0)) return 0;
    if (end != sp_ip_make(192, 168, 1, 255)) return 0;

    err = sp_target_parse_cidr("10.0.0.0/8", &start, &end);
    if (err != SP_OK) return 0;
    if (start != sp_ip_make(10, 0, 0, 0)) return 0;
    if (end != sp_ip_make(10, 255, 255, 255)) return 0;

    err = sp_target_parse_cidr("192.168.1.100/32", &start, &end);
    if (err != SP_OK) return 0;
    if (start != end) return 0;
    if (start != sp_ip_make(192, 168, 1, 100)) return 0;

    return 1;
}

static int test_target_parse_range(void) {
    uint32_t start, end;
    sp_err_t err = sp_target_parse_range("192.168.1.1-192.168.1.10", &start, &end);
    if (err != SP_OK) return 0;
    if (start != sp_ip_make(192, 168, 1, 1)) return 0;
    if (end != sp_ip_make(192, 168, 1, 10)) return 0;

    err = sp_target_parse_range("192.168.1.10-192.168.1.1", &start, &end);
    if (err == SP_OK) return 0;

    return 1;
}

static int test_target_parse_ports(void) {
    uint16_t ports[100];
    size_t count = 0;

    sp_err_t err = sp_target_parse_ports("80,443,8000-8005", ports, 100, &count);
    if (err != SP_OK) return 0;
    if (count != 8) return 0;
    if (ports[0] != 80) return 0;
    if (ports[1] != 443) return 0;
    if (ports[2] != 8000) return 0;
    if (ports[7] != 8005) return 0;

    return 1;
}

static int test_target_add_and_count(void) {
    sp_target_set_t *ts;
    sp_err_t err = sp_target_create(&ts);
    if (err != SP_OK) return 0;

    err = sp_target_add_cidr(ts, "192.168.1.0/30");
    if (err != SP_OK) { sp_target_destroy(ts); return 0; }

    err = sp_target_add_port_spec(ts, "80,443");
    if (err != SP_OK) { sp_target_destroy(ts); return 0; }

    err = sp_target_finalize(ts);
    if (err != SP_OK) { sp_target_destroy(ts); return 0; }

    if (sp_target_count(ts) != 4) { sp_target_destroy(ts); return 0; }
    if (sp_target_port_count(ts) != 2) { sp_target_destroy(ts); return 0; }

    sp_target_destroy(ts);
    return 1;
}

static int test_target_exclude(void) {
    sp_target_set_t *ts;
    sp_target_create(&ts);

    sp_target_add_cidr(ts, "192.168.1.0/24");
    sp_target_add_port_spec(ts, "80");
    sp_target_exclude_cidr(ts, "192.168.1.100/32");

    sp_target_finalize(ts);

    if (sp_target_count(ts) != 255) { sp_target_destroy(ts); return 0; }

    sp_target_destroy(ts);
    return 1;
}

static int test_target_iterator(void) {
    sp_target_set_t *ts;
    sp_target_create(&ts);

    sp_target_add_cidr(ts, "10.0.0.0/30");
    sp_target_add_port_spec(ts, "80,443");
    sp_target_finalize(ts);

    sp_target_iter_t it;
    sp_target_iter_init(&it, ts, 0);

    uint64_t count = 0;
    uint32_t ip;
    uint16_t port;
    while (sp_target_iter_next(&it, &ip, &port)) {
        count++;
        if (count > 100) break;
    }

    if (count != 8) { sp_target_destroy(ts); return 0; }

    sp_target_destroy(ts);
    return 1;
}

static int test_target_iterator_save_restore(void) {
    sp_target_set_t *ts;
    sp_target_create(&ts);
    sp_target_add_cidr(ts, "10.0.0.0/24");
    sp_target_add_port_spec(ts, "80");
    sp_target_finalize(ts);

    sp_target_iter_t it;
    sp_target_iter_init(&it, ts, 42);

    uint32_t ip;
    uint16_t port;
    for (int i = 0; i < 10; i++) {
        sp_target_iter_next(&it, &ip, &port);
    }

    const char *tmpfile = "/tmp/spidermap_test_save";
    sp_err_t err = sp_target_iter_save(&it, tmpfile);
    if (err != SP_OK) { sp_target_destroy(ts); return 0; }

    uint64_t saved_idx = sp_target_iter_index(&it);

    sp_target_iter_t it2;
    sp_target_iter_init(&it2, ts, 42);
    err = sp_target_iter_restore(&it2, tmpfile);
    if (err != SP_OK) { sp_target_destroy(ts); unlink(tmpfile); return 0; }

    if (sp_target_iter_index(&it2) != saved_idx) { sp_target_destroy(ts); unlink(tmpfile); return 0; }

    unlink(tmpfile);
    sp_target_destroy(ts);
    return 1;
}

static int test_target_resolve(void) {
    uint32_t ip;
    sp_err_t err = sp_target_resolve("127.0.0.1", &ip);
    if (err != SP_OK) return 0;
    if (ip != sp_ip_make(127, 0, 0, 1)) return 0;
    return 1;
}

static int test_scanner_init(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_err_t err = sp_scanner_init(ctx);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    if (sp_scanner_running(ctx)) { sp_destroy(ctx); return 0; }

    sp_scanner_cleanup(ctx);
    sp_destroy(ctx);
    return 1;
}

static int test_scanner_start_stop(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_target_create(&ctx->targets);
    sp_target_add_cidr(ctx->targets, "127.0.0.1/32");
    sp_target_add_port_spec(ctx->targets, "80");
    sp_target_finalize(ctx->targets);

    sp_scanner_init(ctx);

    sp_err_t err = sp_scanner_start(ctx);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    usleep(50000);

    if (!sp_scanner_running(ctx)) { sp_destroy(ctx); return 0; }

    sp_scanner_stop(ctx);
    sp_scanner_wait(ctx);

    if (sp_scanner_running(ctx)) { sp_destroy(ctx); return 0; }

    sp_destroy(ctx);
    return 1;
}

static int test_scanner_stats(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_target_create(&ctx->targets);
    sp_target_add_cidr(ctx->targets, "127.0.0.1/32");
    sp_target_add_port_spec(ctx->targets, "80");
    sp_target_finalize(ctx->targets);

    sp_scanner_init(ctx);

    sp_scan_stats_t stats;
    sp_err_t err = sp_scanner_stats(ctx, &stats);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }
    if (stats.phase != SP_SCAN_PHASE_IDLE) { sp_destroy(ctx); return 0; }

    sp_destroy(ctx);
    return 1;
}

static int test_scanner_progress(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    double p = sp_scanner_progress(ctx);
    if (p != 0.0) { sp_destroy(ctx); return 0; }

    sp_destroy(ctx);
    return 1;
}

static int test_version(void) {
    const char *v = sp_version();
    if (!v) return 0;
    if (strcmp(v, SP_VERSION_STRING) != 0) return 0;
    return 1;
}

static int test_permutation_basic(void) {
    sp_permutation_t perm;
    sp_err_t err = sp_perm_init(&perm, 1000, 0xDEADBEEF);
    if (err != SP_OK) return 0;

    if (sp_perm_total(&perm) != 1000) return 0;

    uint64_t seen[1000] = {0};
    int unique = 0;
    for (uint64_t i = 0; i < 1000; i++) {
        uint64_t mapped = sp_perm_map(&perm, i);
        if (mapped >= 1000) return 0;
        if (seen[mapped] == 0) {
            seen[mapped] = 1;
            unique++;
        }
    }

    if (unique < 900) return 0;

    return 1;
}

static int test_permutation_deterministic(void) {
    sp_permutation_t p1, p2;
    sp_perm_init(&p1, 500, 12345);
    sp_perm_init(&p2, 500, 12345);

    for (uint64_t i = 0; i < 500; i++) {
        if (sp_perm_map(&p1, i) != sp_perm_map(&p2, i)) return 0;
    }

    return 1;
}

static int test_permutation_different_seeds(void) {
    sp_permutation_t p1, p2;
    sp_perm_init(&p1, 500, 11111);
    sp_perm_init(&p2, 500, 22222);

    int different = 0;
    for (uint64_t i = 0; i < 100; i++) {
        if (sp_perm_map(&p1, i) != sp_perm_map(&p2, i)) different++;
    }

    return different > 50;
}

static int test_permutation_shard(void) {
    sp_permutation_t full, s0, s1;
    sp_perm_init(&full, 1000, 42);
    sp_perm_init_shard(&s0, 1000, 42, 0, 2);
    sp_perm_init_shard(&s1, 1000, 42, 1, 2);

    if (sp_perm_total(&s0) == 0) return 0;
    if (sp_perm_total(&s1) == 0) return 0;
    if (sp_perm_total(&s0) + sp_perm_total(&s1) != 1000) return 0;

    return 1;
}

static int test_permutation_save_restore(void) {
    sp_permutation_t p1;
    sp_perm_init(&p1, 1000, 99999);
    sp_perm_set_index(&p1, 42);

    const char *tmpfile = "/tmp/spidermap_test_perm";
    sp_err_t err = sp_perm_save(&p1, tmpfile);
    if (err != SP_OK) return 0;

    sp_permutation_t p2;
    memset(&p2, 0, sizeof(p2));
    err = sp_perm_restore(&p2, tmpfile);
    if (err != SP_OK) { unlink(tmpfile); return 0; }

    if (sp_perm_get_index(&p2) != 42) { unlink(tmpfile); return 0; }
    if (sp_perm_total(&p2) != 1000) { unlink(tmpfile); return 0; }

    for (uint64_t i = 0; i < 100; i++) {
        if (sp_perm_map(&p1, i) != sp_perm_map(&p2, i)) { unlink(tmpfile); return 0; }
    }

    unlink(tmpfile);
    return 1;
}

static int test_permutation_to_target(void) {
    sp_permutation_t perm;
    sp_perm_init(&perm, 1000, 42);

    uint64_t ip_idx;
    uint16_t port;
    sp_perm_to_target(&perm, 0, 100, 10, &ip_idx, &port);
    if (ip_idx != 0 || port != 0) return 0;

    sp_perm_to_target(&perm, 15, 100, 10, &ip_idx, &port);
    if (ip_idx != 1 || port != 5) return 0;

    sp_perm_to_target(&perm, 99, 100, 10, &ip_idx, &port);
    if (ip_idx != 9 || port != 9) return 0;

    return 1;
}

static int test_engine_create_destroy(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_engine_t *eng = NULL;
    sp_err_t err = sp_engine_create(&eng, ctx);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }
    if (!eng) { sp_destroy(ctx); return 0; }

    sp_engine_destroy(eng);
    sp_destroy(ctx);
    return 1;
}

static int test_engine_start_stop(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_target_create(&ctx->targets);
    sp_target_add_cidr(ctx->targets, "127.0.0.1/32");
    sp_target_add_port_spec(ctx->targets, "80");
    sp_target_finalize(ctx->targets);

    sp_engine_t *eng = NULL;
    sp_engine_create(&eng, ctx);
    if (!eng) { sp_destroy(ctx); return 0; }

    sp_err_t err = sp_engine_start(eng);
    if (err != SP_OK) { sp_engine_destroy(eng); sp_destroy(ctx); return 0; }

    usleep(100000);

    sp_engine_stop(eng);
    sp_engine_wait(eng);

    if (sp_engine_running(eng)) { sp_engine_destroy(eng); sp_destroy(ctx); return 0; }

    sp_engine_destroy(eng);
    sp_destroy(ctx);
    return 1;
}

static int test_callbacks(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_err_t err = sp_set_callback_result(ctx, NULL, NULL);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    err = sp_set_callback_port(ctx, NULL, NULL);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    err = sp_set_callback_progress(ctx, NULL, NULL);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    err = sp_set_callback_log(ctx, NULL, NULL);
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    sp_destroy(ctx);
    return 1;
}

static int test_add_target_api(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_err_t err = sp_add_target(ctx, "127.0.0.1");
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    err = sp_add_target(ctx, "192.168.1.0/24");
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    err = sp_add_target(ctx, "10.0.0.1-10.0.0.10");
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    err = sp_add_port(ctx, "80,443,8000-8010");
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    sp_destroy(ctx);
    return 1;
}

static int test_exclude_target_api(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 0;

    sp_add_target(ctx, "192.168.1.0/24");
    sp_err_t err = sp_exclude_target(ctx, "192.168.1.100/32");
    if (err != SP_OK) { sp_destroy(ctx); return 0; }

    sp_destroy(ctx);
    return 1;
}

int main(void) {
    printf("=== Scanner Unit Tests ===\n\n");

    printf("[Context & Config]\n");
    TEST(create_destroy);
    TEST(config_default);
    TEST(config_validate);
    TEST(config_timing_templates);
    TEST(version);
    TEST(callbacks);

    printf("\n[Target Parsing]\n");
    TEST(target_parse_cidr);
    TEST(target_parse_range);
    TEST(target_parse_ports);
    TEST(target_resolve);

    printf("\n[Target Management]\n");
    TEST(target_add_and_count);
    TEST(target_exclude);
    TEST(target_iterator);
    TEST(target_iterator_save_restore);
    TEST(add_target_api);
    TEST(exclude_target_api);

    printf("\n[Permutation]\n");
    TEST(permutation_basic);
    TEST(permutation_deterministic);
    TEST(permutation_different_seeds);
    TEST(permutation_shard);
    TEST(permutation_save_restore);
    TEST(permutation_to_target);

    printf("\n[Scanner]\n");
    TEST(scanner_init);
    TEST(scanner_start_stop);
    TEST(scanner_stats);
    TEST(scanner_progress);

    printf("\n[Engine]\n");
    TEST(engine_create_destroy);
    TEST(engine_start_stop);

    printf("\n=== Results: %d/%d passed, %d failed ===\n",
           tests_passed, tests_run, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
