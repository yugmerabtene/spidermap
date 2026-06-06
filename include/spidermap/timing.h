#ifndef SPIDERMAP_TIMING_H
#define SPIDERMAP_TIMING_H

#include "types.h"
#include "config.h"
#include <stdatomic.h>

#define SP_RTT_ALPHA 8
#define SP_RTT_BETA  4
#define SP_RTT_MAX_SAMPLES 1024

typedef struct {
    double srtt;
    double rttvar;
    double rto;
    double min_rtt;
    double max_rtt;
    double initial_rtt;
    uint32_t sample_count;
} sp_rtt_t;

typedef enum {
    SP_CONGESTION_SLOW_START = 0,
    SP_CONGESTION_AVOIDANCE = 1,
    SP_CONGESTION_RECOVERY = 2
} sp_congestion_phase_t;

typedef struct {
    sp_congestion_phase_t phase;
    double  cwnd;
    double  ssthresh;
    double  min_cwnd;
    double  max_cwnd;
    uint32_t dup_acks;
    uint64_t total_acks;
    uint64_t total_losses;
} sp_congestion_t;

typedef struct {
    uint32_t min_rate;
    uint32_t max_rate;
    atomic_uint_least32_t current_rate;
    uint32_t initial_rate;
    int64_t  last_adjust_us;
    uint32_t adjust_interval_us;
    uint64_t tokens;
    uint64_t max_tokens;
    int64_t  last_token_us;
} sp_rate_limit_t;

typedef struct {
    sp_rtt_t          rtt;
    sp_congestion_t   congestion;
    sp_rate_limit_t   rate;
    uint32_t          scan_delay_ms;
    uint32_t          max_scan_delay_ms;
    uint32_t          min_parallelism;
    uint32_t          max_parallelism;
    sp_timing_level_t level;
} sp_timing_t;

sp_err_t sp_timing_init(sp_timing_t *t, const sp_config_t *cfg);
sp_err_t sp_timing_apply_template(sp_timing_t *t, sp_timing_level_t level);

sp_err_t sp_rtt_init(sp_rtt_t *rtt, double initial_ms, double min_ms, double max_ms);
void     sp_rtt_update(sp_rtt_t *rtt, double sample_ms);
double   sp_rtt_timeout(const sp_rtt_t *rtt);
double   sp_rtt_srtt(const sp_rtt_t *rtt);

sp_err_t sp_congestion_init(sp_congestion_t *cg, double initial_cwnd, double ssthresh);
void     sp_congestion_on_ack(sp_congestion_t *cg);
void     sp_congestion_on_loss(sp_congestion_t *cg);
double   sp_congestion_window(const sp_congestion_t *cg);
sp_congestion_phase_t sp_congestion_phase(const sp_congestion_t *cg);

sp_err_t sp_rate_init(sp_rate_limit_t *rl, uint32_t min_pps, uint32_t max_pps);
bool     sp_rate_allow(sp_rate_limit_t *rl);
void     sp_rate_adjust(sp_rate_limit_t *rl, int64_t now_us);
uint32_t sp_rate_current(const sp_rate_limit_t *rl);

void     sp_timing_adapt(sp_timing_t *t, int64_t now_us);
uint32_t sp_timing_get_rate(const sp_timing_t *t);
double   sp_timing_get_timeout(const sp_timing_t *t);
uint32_t sp_timing_get_parallelism(const sp_timing_t *t);

#endif
