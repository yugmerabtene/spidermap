#ifndef SPIDERMAP_STEALTH_SCAN_H
#define SPIDERMAP_STEALTH_SCAN_H

#include "spidermap/types.h"

sp_err_t sp_fin_scan_init(sp_ctx_t *ctx);
sp_err_t sp_fin_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_fin_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_null_scan_init(sp_ctx_t *ctx);
sp_err_t sp_null_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_null_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_xmas_scan_init(sp_ctx_t *ctx);
sp_err_t sp_xmas_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_xmas_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_maimon_scan_init(sp_ctx_t *ctx);
sp_err_t sp_maimon_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_maimon_scan_cleanup(sp_ctx_t *ctx);

#endif
