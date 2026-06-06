#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include <sys/resource.h>

#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/core.h"
#include "spidermap/scanner.h"
#include "spidermap/target.h"
#include "spidermap/permutation.h"

#define BENCH_ITERATIONS 3

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

static size_t get_memory_rss(void)
{
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        return (size_t)ru.ru_maxrss * 1024;
    }
    return 0;
}

typedef struct {
    const char *name;
    double     value;
    const char *unit;
} bench_result_t;

static bench_result_t results[64];
static int result_count = 0;

static void record(const char *name, double value, const char *unit)
{
    if (result_count < 64) {
        results[result_count].name = name;
        results[result_count].value = value;
        results[result_count].unit = unit;
        result_count++;
    }
}

static void bench_context_lifecycle(void)
{
    printf("[bench_context_lifecycle]\n");

    int64_t start = now_us();
    int iterations = 10000;

    for (int i = 0; i < iterations; i++) {
        sp_ctx_t *ctx = sp_create();
        if (ctx) sp_destroy(ctx);
    }

    int64_t elapsed = now_us() - start;
    double per_op = (double)elapsed / iterations;

    printf("  Create+Destroy x%d: %" PRId64 " us total, %.2f us/op\n",
           iterations, elapsed, per_op);
    record("context_lifecycle", per_op, "us/op");
}

static void bench_target_parsing(void)
{
    printf("[bench_target_parsing]\n");

    int64_t start = now_us();
    int iterations = 1000;

    for (int i = 0; i < iterations; i++) {
        sp_target_set_t *ts = NULL;
        sp_target_create(&ts);
        if (ts) {
            sp_target_add_cidr(ts, "10.0.0.0/16");
            sp_target_add_port_spec(ts, "1-1024");
            sp_target_finalize(ts);
            sp_target_destroy(ts);
        }
    }

    int64_t elapsed = now_us() - start;
    double per_op = (double)elapsed / iterations;

    printf("  Parse 10.0.0.0/16 + 1-1024 x%d: %" PRId64 " us total, %.2f us/op\n",
           iterations, elapsed, per_op);
    record("target_parse", per_op, "us/op");
}

static void bench_permutation(void)
{
    printf("[bench_permutation]\n");

    uint64_t total = 1000000;
    sp_permutation_t perm;
    sp_perm_init(&perm, total, 0xDEADBEEF);

    int64_t start = now_us();
    uint64_t count = 0;

    for (uint64_t i = 0; i < total; i++) {
        uint64_t mapped = sp_perm_map(&perm, i);
        (void)mapped;
        count++;
    }

    int64_t elapsed = now_us() - start;
    double mpps = (double)count / ((double)elapsed / 1000000.0);

    printf("  Permutation map x%" PRIu64 ": %" PRId64 " us, %.2f M mappings/sec\n",
           count, elapsed, mpps / 1000000.0);
    record("permutation_map", mpps / 1000000.0, "Mops/sec");
}

static void bench_scan_localhost(void)
{
    printf("[bench_scan_localhost]\n");

    double best_pps = 0.0;
    int64_t best_time = INT64_MAX;

    for (int iter = 0; iter < BENCH_ITERATIONS; iter++) {
        sp_ctx_t *ctx = sp_create();
        if (!ctx) continue;

        sp_add_target(ctx, "127.0.0.1");
        sp_add_port(ctx, "80,443,8080");

        int64_t start = now_us();
        sp_scan_run(ctx);
        int64_t elapsed = now_us() - start;

        const sp_scan_result_t *res = sp_get_results(ctx);
        if (res && elapsed > 0) {
            double pps = (double)res->packets_sent / ((double)elapsed / 1000000.0);
            if (pps > best_pps) best_pps = pps;
            if (elapsed < best_time) best_time = elapsed;

            printf("  Iteration %d: %" PRId64 " us, %" PRIu64 " packets, %.0f pps\n",
                   iter + 1, elapsed, res->packets_sent, pps);
        }

        sp_destroy(ctx);
    }

    printf("  Best: %.0f pps, %" PRId64 " us\n", best_pps, best_time);
    record("scan_localhost_pps", best_pps, "pps");
    record("scan_localhost_time", (double)best_time, "us");
}

static void bench_scan_subnet(void)
{
    printf("[bench_scan_subnet]\n");

    double best_pps = 0.0;

    for (int iter = 0; iter < BENCH_ITERATIONS; iter++) {
        sp_ctx_t *ctx = sp_create();
        if (!ctx) continue;

        sp_add_target(ctx, "127.0.0.0/28");
        sp_add_port(ctx, "80");

        int64_t start = now_us();
        sp_scan_run(ctx);
        int64_t elapsed = now_us() - start;

        const sp_scan_result_t *res = sp_get_results(ctx);
        if (res && elapsed > 0) {
            double pps = (double)res->packets_sent / ((double)elapsed / 1000000.0);
            if (pps > best_pps) best_pps = pps;

            printf("  Iteration %d: %" PRId64 " us, %" PRIu64 " packets, %.0f pps\n",
                   iter + 1, elapsed, res->packets_sent, pps);
        }

        sp_destroy(ctx);
    }

    printf("  Best: %.0f pps\n", best_pps);
    record("scan_subnet_pps", best_pps, "pps");
}

static void bench_memory_usage(void)
{
    printf("[bench_memory_usage]\n");

    size_t base_rss = get_memory_rss();

    sp_ctx_t *ctx = sp_create();
    if (ctx) {
        sp_add_target(ctx, "10.0.0.0/16");
        sp_add_port(ctx, "1-1024");

        size_t after_setup = get_memory_rss();

        sp_scan_run(ctx);

        size_t after_scan = get_memory_rss();

        printf("  Base RSS:      %zu KB\n", base_rss / 1024);
        printf("  After setup:   %zu KB (+%zu KB)\n",
               after_setup / 1024, (after_setup - base_rss) / 1024);
        printf("  After scan:    %zu KB (+%zu KB)\n",
               after_scan / 1024, (after_scan - base_rss) / 1024);

        record("memory_setup", (double)(after_setup - base_rss) / 1024.0, "KB");
        record("memory_scan", (double)(after_scan - base_rss) / 1024.0, "KB");

        sp_destroy(ctx);
    }

    size_t after_destroy = get_memory_rss();
    printf("  After destroy: %zu KB (+%zu KB from base)\n",
           after_destroy / 1024, (after_destroy > base_rss ? after_destroy - base_rss : 0) / 1024);
    record("memory_after_destroy", (double)(after_destroy > base_rss ? after_destroy - base_rss : 0) / 1024.0, "KB");
}

static void bench_config_parse(void)
{
    printf("[bench_config_parse]\n");

    int iterations = 10000;
    int64_t start = now_us();

    for (int i = 0; i < iterations; i++) {
        sp_config_t cfg;
        sp_config_default(&cfg);
        char *argv[] = {"spidermap", "-sS", "-p", "80,443", "-T4", "127.0.0.1"};
        sp_config_parse(&cfg, 6, argv);
        if (cfg.target_list) {
            for (size_t j = 0; j < cfg.target_count; j++)
                free(cfg.target_list[j]);
            free(cfg.target_list);
        }
        if (cfg.ports) free(cfg.ports);
    }

    int64_t elapsed = now_us() - start;
    double per_op = (double)elapsed / iterations;

    printf("  Config parse x%d: %" PRId64 " us total, %.2f us/op\n",
           iterations, elapsed, per_op);
    record("config_parse", per_op, "us/op");
}

static void print_summary(void)
{
    printf("\n");
    printf("============================================================\n");
    printf(" Benchmark Summary\n");
    printf("============================================================\n");
    printf("  %-30s %15s  %s\n", "Metric", "Value", "Unit");
    printf("  %-30s %15s  %s\n", "------------------------------",
           "---------------", "----------");

    for (int i = 0; i < result_count; i++) {
        printf("  %-30s %15.2f  %s\n",
               results[i].name, results[i].value, results[i].unit);
    }

    printf("============================================================\n");
}

int main(void)
{
    printf("=== SpiderMap Benchmarks ===\n\n");

    bench_context_lifecycle();
    bench_target_parsing();
    bench_permutation();
    bench_config_parse();
    bench_scan_localhost();
    bench_scan_subnet();
    bench_memory_usage();

    print_summary();

    return 0;
}
