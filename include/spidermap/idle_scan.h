#ifndef SPIDERMAP_IDLE_SCAN_H
#define SPIDERMAP_IDLE_SCAN_H

#include "spidermap/types.h"

sp_err_t sp_idle_scan_init(sp_ctx_t *ctx);
sp_err_t sp_idle_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_idle_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_idle_probe_zombie(sp_ctx_t *ctx, uint32_t zombie_ip,
                               uint16_t *ip_id_out);
sp_err_t sp_idle_check_zombie(sp_ctx_t *ctx, uint32_t zombie_ip,
                               int16_t *ipid_diff_out);

#endif
