#include "spidermap/timing.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

sp_err_t sp_rtt_init(sp_rtt_t *rtt, double initial_ms, double min_ms, double max_ms) {
    if (!rtt) return SP_ERR_INVAL;
    memset(rtt, 0, sizeof(*rtt));
    rtt->srtt = initial_ms;
    rtt->rttvar = initial_ms / 2.0;
    rtt->rto = initial_ms;
    rtt->min_rtt = min_ms;
    rtt->max_rtt = max_ms;
    rtt->initial_rtt = initial_ms;
    rtt->sample_count = 0;
    if (rtt->rto < 1.0) rtt->rto = 1.0;
    if (rtt->rto > max_ms) rtt->rto = max_ms;
    return SP_OK;
}

void sp_rtt_update(sp_rtt_t *rtt, double sample_ms) {
    if (!rtt) return;
    if (sample_ms < 0.0) sample_ms = 0.0;
    rtt->sample_count++;
    if (rtt->sample_count == 1) {
        rtt->srtt = sample_ms;
        rtt->rttvar = sample_ms / 2.0;
    } else {
        double delta = sample_ms - rtt->srtt;
        rtt->rttvar = ((double)SP_RTT_BETA * rtt->rttvar + fabs(delta)) / (double)(SP_RTT_BETA + 1);
        rtt->srtt = ((double)SP_RTT_ALPHA * rtt->srtt + sample_ms) / (double)(SP_RTT_ALPHA + 1);
    }
    double rto = rtt->srtt + 4.0 * rtt->rttvar;
    if (rto < rtt->min_rtt) rto = rtt->min_rtt;
    if (rto > rtt->max_rtt) rto = rtt->max_rtt;
    rtt->rto = rto;
}

double sp_rtt_timeout(const sp_rtt_t *rtt) {
    if (!rtt) return 1000.0;
    return rtt->rto;
}

double sp_rtt_srtt(const sp_rtt_t *rtt) {
    if (!rtt) return 500.0;
    return rtt->srtt;
}

sp_err_t sp_congestion_init(sp_congestion_t *cg, double initial_cwnd, double ssthresh) {
    if (!cg) return SP_ERR_INVAL;
    memset(cg, 0, sizeof(*cg));
    cg->phase = SP_CONGESTION_SLOW_START;
    cg->cwnd = initial_cwnd;
    cg->ssthresh = ssthresh;
    cg->min_cwnd = 1.0;
    cg->max_cwnd = 100000.0;
    cg->dup_acks = 0;
    cg->total_acks = 0;
    cg->total_losses = 0;
    return SP_OK;
}

void sp_congestion_on_ack(sp_congestion_t *cg) {
    if (!cg) return;
    cg->total_acks++;
    cg->dup_acks = 0;
    switch (cg->phase) {
        case SP_CONGESTION_SLOW_START:
            cg->cwnd += 1.0;
            if (cg->cwnd >= cg->ssthresh) cg->phase = SP_CONGESTION_AVOIDANCE;
            break;
        case SP_CONGESTION_AVOIDANCE:
            cg->cwnd += 1.0 / cg->cwnd;
            break;
        case SP_CONGESTION_RECOVERY:
            break;
    }
    if (cg->cwnd > cg->max_cwnd) cg->cwnd = cg->max_cwnd;
    if (cg->cwnd < cg->min_cwnd) cg->cwnd = cg->min_cwnd;
}

void sp_congestion_on_loss(sp_congestion_t *cg) {
    if (!cg) return;
    cg->total_losses++;
    cg->ssthresh = cg->cwnd / 2.0;
    if (cg->ssthresh < 2.0) cg->ssthresh = 2.0;
    cg->cwnd = cg->ssthresh;
    cg->phase = SP_CONGESTION_AVOIDANCE;
    if (cg->cwnd < cg->min_cwnd) cg->cwnd = cg->min_cwnd;
}

double sp_congestion_window(const sp_congestion_t *cg) {
    if (!cg) return 1.0;
    return cg->cwnd;
}

sp_congestion_phase_t sp_congestion_phase(const sp_congestion_t *cg) {
    if (!cg) return SP_CONGESTION_SLOW_START;
    return cg->phase;
}

sp_err_t sp_rate_init(sp_rate_limit_t *rl, uint32_t min_pps, uint32_t max_pps) {
    if (!rl) return SP_ERR_INVAL;
    if (min_pps > max_pps && max_pps > 0) return SP_ERR_INVAL;
    memset(rl, 0, sizeof(*rl));
    rl->min_rate = min_pps;
    rl->max_rate = max_pps;
    rl->initial_rate = max_pps > 0 ? max_pps : 1000;
    atomic_store(&rl->current_rate, rl->initial_rate);
    rl->adjust_interval_us = 100000;
    rl->max_tokens = max_pps > 0 ? max_pps : 1000;
    rl->tokens = rl->max_tokens;
    return SP_OK;
}

bool sp_rate_allow(sp_rate_limit_t *rl) {
    if (!rl) return true;
    uint64_t tokens = rl->tokens;
    if (tokens == 0) return false;
    rl->tokens = tokens - 1;
    return true;
}

void sp_rate_adjust(sp_rate_limit_t *rl, int64_t now_us) {
    if (!rl) return;
    if (rl->last_token_us == 0) { rl->last_token_us = now_us; return; }
    int64_t elapsed = now_us - rl->last_token_us;
    if (elapsed <= 0) return;
    uint32_t rate = atomic_load(&rl->current_rate);
    uint64_t new_tokens = (uint64_t)rate * (uint64_t)elapsed / 1000000ULL;
    rl->tokens += new_tokens;
    if (rl->tokens > rl->max_tokens) rl->tokens = rl->max_tokens;
    rl->last_token_us = now_us;
}

uint32_t sp_rate_current(const sp_rate_limit_t *rl) {
    if (!rl) return 0;
    return atomic_load(&((sp_rate_limit_t *)rl)->current_rate);
}

sp_err_t sp_timing_init(sp_timing_t *t, const sp_config_t *cfg) {
    if (!t || !cfg) return SP_ERR_INVAL;
    memset(t, 0, sizeof(*t));
    t->level = cfg->timing;
    sp_rtt_init(&t->rtt, (double)cfg->initial_rtt_ms, (double)cfg->min_rtt_ms, (double)cfg->max_rtt_ms);
    double initial_cwnd = (double)cfg->min_parallelism;
    if (initial_cwnd < 1.0) initial_cwnd = 1.0;
    double ssthresh = (double)cfg->max_parallelism;
    sp_congestion_init(&t->congestion, initial_cwnd, ssthresh);
    uint32_t min_rate = cfg->min_rate;
    uint32_t max_rate = cfg->max_rate;
    if (max_rate == 0) max_rate = 10000;
    sp_rate_init(&t->rate, min_rate, max_rate);
    t->scan_delay_ms = cfg->scan_delay_ms;
    t->max_scan_delay_ms = cfg->max_scan_delay_ms;
    t->min_parallelism = cfg->min_parallelism;
    t->max_parallelism = cfg->max_parallelism;
    return SP_OK;
}

sp_err_t sp_timing_apply_template(sp_timing_t *t, sp_timing_level_t level) {
    if (!t) return SP_ERR_INVAL;
    t->level = level;
    switch (level) {
        case SP_TIMING_PARANOID:   sp_rate_init(&t->rate, 0, 1);     t->scan_delay_ms = 300000; break;
        case SP_TIMING_SNEAKY:     sp_rate_init(&t->rate, 0, 5);     t->scan_delay_ms = 15000;  break;
        case SP_TIMING_POLITE:     sp_rate_init(&t->rate, 0, 10);    t->scan_delay_ms = 100;    break;
        case SP_TIMING_NORMAL:     sp_rate_init(&t->rate, 0, 1000);  t->scan_delay_ms = 0;      break;
        case SP_TIMING_AGGRESSIVE: sp_rate_init(&t->rate, 0, 10000); t->scan_delay_ms = 0;      break;
        case SP_TIMING_INSANE:     sp_rate_init(&t->rate, 0, 100000);t->scan_delay_ms = 0;      break;
    }
    return SP_OK;
}

void sp_timing_adapt(sp_timing_t *t, int64_t now_us) {
    if (!t) return;
    (void)now_us;
    double cwnd = sp_congestion_window(&t->congestion);
    double factor = cwnd / (double)t->max_parallelism;
    if (factor > 1.0) factor = 1.0;
    if (factor < 0.01) factor = 0.01;
    uint32_t new_rate = (uint32_t)((double)t->rate.max_rate * factor);
    if (new_rate < t->rate.min_rate) new_rate = t->rate.min_rate;
    if (new_rate > t->rate.max_rate) new_rate = t->rate.max_rate;
    atomic_store(&t->rate.current_rate, new_rate);
}

uint32_t sp_timing_get_rate(const sp_timing_t *t) {
    if (!t) return 0;
    return sp_rate_current(&t->rate);
}

double sp_timing_get_timeout(const sp_timing_t *t) {
    if (!t) return 3000.0;
    return sp_rtt_timeout(&t->rtt);
}

uint32_t sp_timing_get_parallelism(const sp_timing_t *t) {
    if (!t) return 1;
    double cwnd = sp_congestion_window(&t->congestion);
    uint32_t par = (uint32_t)cwnd;
    if (par < t->min_parallelism) par = t->min_parallelism;
    if (par > t->max_parallelism) par = t->max_parallelism;
    return par;
}
