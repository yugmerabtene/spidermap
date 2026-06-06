#include "spidermap/scanner.h"
#include "internal/spidermap_internal.h"
sp_err_t sp_scanner_init(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_scanner_start(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_scanner_stop(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_scanner_wait(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
bool sp_scanner_running(const sp_ctx_t *ctx) { (void)ctx; return false; }
double sp_scanner_progress(const sp_ctx_t *ctx) { (void)ctx; return 0.0; }
sp_err_t sp_scanner_stats(const sp_ctx_t *ctx, sp_scan_stats_t *stats) { (void)ctx; (void)stats; return SP_OK; }
void sp_scanner_cleanup(sp_ctx_t *ctx) { (void)ctx; }
sp_err_t sp_scanner_aggregate_results(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
