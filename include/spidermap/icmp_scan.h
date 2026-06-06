#ifndef SPIDERMAP_ICMP_SCAN_H
#define SPIDERMAP_ICMP_SCAN_H

#include "spidermap/types.h"

sp_err_t sp_icmp_echo_scan_init(sp_ctx_t *ctx);
sp_err_t sp_icmp_echo_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_icmp_echo_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_icmp_timestamp_scan_init(sp_ctx_t *ctx);
sp_err_t sp_icmp_timestamp_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_icmp_timestamp_scan_cleanup(sp_ctx_t *ctx);

sp_err_t sp_icmp_netmask_scan_init(sp_ctx_t *ctx);
sp_err_t sp_icmp_netmask_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_icmp_netmask_scan_cleanup(sp_ctx_t *ctx);

#endif
