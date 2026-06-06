#ifndef SPIDERMAP_SYN_SCAN_H
#define SPIDERMAP_SYN_SCAN_H

#include "spidermap/types.h"

sp_err_t sp_syn_scan_init(sp_ctx_t *ctx);
sp_err_t sp_syn_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_syn_scan_cleanup(sp_ctx_t *ctx);

#endif
