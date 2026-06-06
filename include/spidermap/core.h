#ifndef SPIDERMAP_CORE_H
#define SPIDERMAP_CORE_H

#include "types.h"
#include "config.h"

sp_err_t sp_init(sp_ctx_t *ctx);
sp_err_t sp_scan_start(sp_ctx_t *ctx);
sp_err_t sp_scan_stop(sp_ctx_t *ctx);
sp_err_t sp_scan_wait(sp_ctx_t *ctx);
bool     sp_scan_running(const sp_ctx_t *ctx);
double   sp_scan_progress(const sp_ctx_t *ctx);
const sp_scan_result_t *sp_get_results(const sp_ctx_t *ctx);
sp_err_t sp_scan_run(sp_ctx_t *ctx);
uint64_t sp_packets_sent(const sp_ctx_t *ctx);
uint64_t sp_packets_received(const sp_ctx_t *ctx);
uint64_t sp_hosts_scanned(const sp_ctx_t *ctx);
uint64_t sp_hosts_up(const sp_ctx_t *ctx);
uint64_t sp_ports_open(const sp_ctx_t *ctx);
double   sp_pps(const sp_ctx_t *ctx);
sp_err_t sp_push_start(sp_ctx_t *ctx);
sp_err_t sp_push_stop(sp_ctx_t *ctx);
sp_err_t sp_plugin_load_all(sp_ctx_t *ctx, const char *name);
sp_err_t sp_plugin_unload_all(sp_ctx_t *ctx, const char *name);
sp_err_t sp_plugin_list(sp_ctx_t *ctx, const char **names, size_t *count);
void     sp_free_results(sp_scan_result_t *result);

#endif
