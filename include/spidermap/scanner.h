#ifndef SPIDERMAP_SCANNER_H
#define SPIDERMAP_SCANNER_H

#include "types.h"
#include "config.h"

typedef enum {
    SP_SCAN_PHASE_IDLE = 0,
    SP_SCAN_PHASE_SENDING,
    SP_SCAN_PHASE_RECEIVING,
    SP_SCAN_PHASE_ANALYZING,
    SP_SCAN_PHASE_DONE
} sp_scan_phase_t;

typedef struct {
    sp_scan_phase_t  phase;
    uint64_t         total_targets;
    uint64_t         scanned_targets;
    uint64_t         open_ports;
    uint64_t         up_hosts;
    double           elapsed_sec;
    double           pps;
    double           progress_pct;
} sp_scan_stats_t;

sp_err_t  sp_scanner_init(sp_ctx_t *ctx);
sp_err_t  sp_scanner_start(sp_ctx_t *ctx);
sp_err_t  sp_scanner_stop(sp_ctx_t *ctx);
sp_err_t  sp_scanner_wait(sp_ctx_t *ctx);
bool      sp_scanner_running(const sp_ctx_t *ctx);
double    sp_scanner_progress(const sp_ctx_t *ctx);
sp_err_t  sp_scanner_stats(const sp_ctx_t *ctx, sp_scan_stats_t *stats);
void      sp_scanner_cleanup(sp_ctx_t *ctx);
sp_err_t  sp_scanner_aggregate_results(sp_ctx_t *ctx);

#endif
