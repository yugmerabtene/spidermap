#ifndef SPIDERMAP_ACK_SCAN_H
#define SPIDERMAP_ACK_SCAN_H

#include "spidermap/types.h"

sp_err_t sp_ack_scan_init(sp_ctx_t *ctx);
sp_err_t sp_ack_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_ack_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_window_scan_init(sp_ctx_t *ctx);
sp_err_t sp_window_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_window_scan_cleanup(sp_ctx_t *ctx);

#endif
