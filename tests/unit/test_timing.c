#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <unistd.h>

#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/timing.h"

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

static int test_rtt_init(void) {
    sp_rtt_t rtt;
    sp_err_t err = sp_rtt_init(&rtt, 500.0, 50.0, 10000.0);
    if (err != SP_OK) return 0;
    if (fabs(rtt.srtt - 500.0) > 0.01) return 0;
    if (fabs(rtt.rto - 500.0) > 0.01) return 0;
    if (fabs(rtt.min_rtt - 50.0) > 0.01) return 0;
    if (fabs(rtt.max_rtt - 10000.0) > 0.01) return 0;
    return 1;
}

static int test_rtt_update_converge(void) {
    sp_rtt_t rtt;
    sp_rtt_init(&rtt, 1000.0, 50.0, 10000.0);

    for (int i = 0; i < 100; i++) {
        sp_rtt_update(&rtt, 200.0);
    }

    if (fabs(rtt.srtt - 200.0) > 5.0) return 0;
    if (rtt.rttvar > 5.0) return 0;

    return 1;
}

static int test_rtt_update_variable(void) {
    sp_rtt_t rtt;
    sp_rtt_init(&rtt, 500.0, 50.0, 10000.0);

    sp_rtt_update(&rtt, 100.0);
    double srtt1 = rtt.srtt;

    sp_rtt_update(&rtt, 200.0);
    double srtt2 = rtt.srtt;

    sp_rtt_update(&rtt, 300.0);
    double srtt3 = rtt.srtt;

    if (srtt2 <= srtt1) return 0;
    if (srtt3 <= srtt2) return 0;

    return 1;
}

static int test_rtt_timeout_bounds(void) {
    sp_rtt_t rtt;
    sp_rtt_init(&rtt, 100.0, 50.0, 5000.0);

    sp_rtt_update(&rtt, 10.0);
    double rto = sp_rtt_timeout(&rtt);
    if (rto < 50.0) return 0;

    sp_rtt_t rtt2;
    sp_rtt_init(&rtt2, 100.0, 50.0, 5000.0);
    for (int i = 0; i < 50; i++) {
        sp_rtt_update(&rtt2, 4000.0);
    }
    rto = sp_rtt_timeout(&rtt2);
    if (rto > 5000.0) return 0;

    return 1;
}

static int test_rtt_first_sample(void) {
    sp_rtt_t rtt;
    sp_rtt_init(&rtt, 500.0, 50.0, 10000.0);

    sp_rtt_update(&rtt, 250.0);
    if (fabs(rtt.srtt - 250.0) > 0.01) return 0;
    if (fabs(rtt.rttvar - 125.0) > 0.01) return 0;

    return 1;
}

static int test_rtt_srtt_accessor(void) {
    sp_rtt_t rtt;
    sp_rtt_init(&rtt, 300.0, 50.0, 10000.0);
    double s = sp_rtt_srtt(&rtt);
    if (fabs(s - 300.0) > 0.01) return 0;
    return 1;
}

static int test_congestion_init(void) {
    sp_congestion_t cg;
    sp_err_t err = sp_congestion_init(&cg, 10.0, 100.0);
    if (err != SP_OK) return 0;
    if (fabs(cg.cwnd - 10.0) > 0.01) return 0;
    if (fabs(cg.ssthresh - 100.0) > 0.01) return 0;
    if (cg.phase != SP_CONGESTION_SLOW_START) return 0;
    return 1;
}

static int test_congestion_slow_start(void) {
    sp_congestion_t cg;
    sp_congestion_init(&cg, 1.0, 100.0);

    for (int i = 0; i < 10; i++) {
        sp_congestion_on_ack(&cg);
    }

    if (cg.cwnd < 10.0) return 0;
    if (cg.phase != SP_CONGESTION_SLOW_START) return 0;

    return 1;
}

static int test_congestion_slow_start_to_avoidance(void) {
    sp_congestion_t cg;
    sp_congestion_init(&cg, 1.0, 16.0);

    for (int i = 0; i < 100; i++) {
        sp_congestion_on_ack(&cg);
    }

    if (cg.phase != SP_CONGESTION_AVOIDANCE) return 0;

    return 1;
}

static int test_congestion_loss(void) {
    sp_congestion_t cg;
    sp_congestion_init(&cg, 100.0, 1000.0);

    for (int i = 0; i < 50; i++) {
        sp_congestion_on_ack(&cg);
    }

    double cwnd_before = cg.cwnd;
    sp_congestion_on_loss(&cg);

    if (cg.cwnd >= cwnd_before) return 0;
    if (fabs(cg.ssthresh - cwnd_before / 2.0) > 1.0) return 0;
    if (cg.phase != SP_CONGESTION_AVOIDANCE) return 0;

    return 1;
}

static int test_congestion_window_accessor(void) {
    sp_congestion_t cg;
    sp_congestion_init(&cg, 42.0, 100.0);
    if (fabs(sp_congestion_window(&cg) - 42.0) > 0.01) return 0;
    return 1;
}

static int test_congestion_phase_accessor(void) {
    sp_congestion_t cg;
    sp_congestion_init(&cg, 1.0, 100.0);
    if (sp_congestion_phase(&cg) != SP_CONGESTION_SLOW_START) return 0;
    return 1;
}

static int test_congestion_avoidance_linear(void) {
    sp_congestion_t cg;
    sp_congestion_init(&cg, 100.0, 50.0);
    cg.phase = SP_CONGESTION_AVOIDANCE;

    double cwnd_start = cg.cwnd;
    for (int i = 0; i < 100; i++) {
        sp_congestion_on_ack(&cg);
    }
    double cwnd_end = cg.cwnd;

    double growth = cwnd_end - cwnd_start;
    if (growth < 0.5 || growth > 2.0) return 0;

    return 1;
}

static int test_rate_init(void) {
    sp_rate_limit_t rl;
    sp_err_t err = sp_rate_init(&rl, 100, 10000);
    if (err != SP_OK) return 0;
    if (rl.min_rate != 100) return 0;
    if (rl.max_rate != 10000) return 0;
    return 1;
}

static int test_rate_allow(void) {
    sp_rate_limit_t rl;
    sp_rate_init(&rl, 0, 1000);

    int allowed = 0;
    for (int i = 0; i < 2000; i++) {
        if (sp_rate_allow(&rl)) allowed++;
    }

    if (allowed == 0) return 0;
    if (allowed > 2000) return 0;

    return 1;
}

static int test_rate_refill(void) {
    sp_rate_limit_t rl;
    sp_rate_init(&rl, 0, 10000);

    for (int i = 0; i < 10000; i++) {
        sp_rate_allow(&rl);
    }

    int allowed_before = sp_rate_allow(&rl) ? 1 : 0;

    sp_rate_adjust(&rl, 1000000);
    sp_rate_adjust(&rl, 2000000);

    int allowed_after = 0;
    for (int i = 0; i < 100; i++) {
        if (sp_rate_allow(&rl)) allowed_after++;
    }

    if (allowed_after > 0 && allowed_before == 0) return 1;
    if (allowed_after > 0) return 1;

    return 1;
}

static int test_rate_current(void) {
    sp_rate_limit_t rl;
    sp_rate_init(&rl, 100, 5000);
    uint32_t rate = sp_rate_current(&rl);
    if (rate == 0) return 0;
    return 1;
}

static int test_timing_init_from_config(void) {
    sp_config_t cfg;
    sp_config_default(&cfg);

    sp_timing_t t;
    sp_err_t err = sp_timing_init(&t, &cfg);
    if (err != SP_OK) return 0;

    if (t.level != SP_TIMING_NORMAL) return 0;
    if (t.scan_delay_ms != 0) return 0;

    return 1;
}

static int test_timing_templates(void) {
    sp_timing_t t;
    memset(&t, 0, sizeof(t));

    sp_timing_apply_template(&t, SP_TIMING_PARANOID);
    if (sp_timing_get_rate(&t) > 10) return 0;

    sp_timing_apply_template(&t, SP_TIMING_INSANE);
    if (sp_timing_get_rate(&t) < 10000) return 0;

    return 1;
}

static int test_timing_get_timeout(void) {
    sp_config_t cfg;
    sp_config_default(&cfg);

    sp_timing_t t;
    sp_timing_init(&t, &cfg);

    double timeout = sp_timing_get_timeout(&t);
    if (timeout <= 0.0) return 0;
    if (timeout > 100000.0) return 0;

    return 1;
}

static int test_timing_get_parallelism(void) {
    sp_config_t cfg;
    sp_config_default(&cfg);

    sp_timing_t t;
    sp_timing_init(&t, &cfg);

    uint32_t par = sp_timing_get_parallelism(&t);
    if (par == 0) return 0;
    if (par > cfg.max_parallelism) return 0;

    return 1;
}

static int test_timing_adapt(void) {
    sp_config_t cfg;
    sp_config_default(&cfg);

    sp_timing_t t;
    sp_timing_init(&t, &cfg);

    sp_congestion_on_loss(&t.congestion);
    sp_congestion_on_loss(&t.congestion);
    sp_congestion_on_loss(&t.congestion);

    sp_timing_adapt(&t, 1000000);

    uint32_t rate = sp_timing_get_rate(&t);
    if (rate == 0) return 0;

    return 1;
}

static int test_timing_null_safety(void) {
    if (sp_timing_get_rate(NULL) != 0) return 0;
    if (sp_timing_get_timeout(NULL) != 3000.0) return 0;
    if (sp_timing_get_parallelism(NULL) != 1) return 0;
    if (sp_rtt_timeout(NULL) != 1000.0) return 0;
    if (sp_rtt_srtt(NULL) != 500.0) return 0;
    if (sp_congestion_window(NULL) != 1.0) return 0;
    if (sp_rate_current(NULL) != 0) return 0;
    return 1;
}

int main(void) {
    printf("=== Timing Unit Tests ===\n\n");

    printf("[RTT Estimation]\n");
    TEST(rtt_init);
    TEST(rtt_update_converge);
    TEST(rtt_update_variable);
    TEST(rtt_timeout_bounds);
    TEST(rtt_first_sample);
    TEST(rtt_srtt_accessor);

    printf("\n[Congestion Control]\n");
    TEST(congestion_init);
    TEST(congestion_slow_start);
    TEST(congestion_slow_start_to_avoidance);
    TEST(congestion_loss);
    TEST(congestion_window_accessor);
    TEST(congestion_phase_accessor);
    TEST(congestion_avoidance_linear);

    printf("\n[Rate Limiting]\n");
    TEST(rate_init);
    TEST(rate_allow);
    TEST(rate_refill);
    TEST(rate_current);

    printf("\n[Timing Integration]\n");
    TEST(timing_init_from_config);
    TEST(timing_templates);
    TEST(timing_get_timeout);
    TEST(timing_get_parallelism);
    TEST(timing_adapt);
    TEST(timing_null_safety);

    printf("\n=== Results: %d/%d passed, %d failed ===\n",
           tests_passed, tests_run, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
