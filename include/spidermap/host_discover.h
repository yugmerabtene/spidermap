#ifndef SPIDERMAP_HOST_DISCOVER_H
#define SPIDERMAP_HOST_DISCOVER_H

#include "spidermap/types.h"

sp_err_t sp_host_discover_init(sp_ctx_t *ctx);
sp_err_t sp_host_discover_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_host_discover_cleanup(sp_ctx_t *ctx);

sp_err_t sp_arp_discover(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_icmp_discover(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_tcp_syn_discover(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_udp_discover(sp_ctx_t *ctx, const sp_target_t *target);

bool     sp_host_is_up(const sp_target_t *target);
bool     sp_host_is_local(const sp_target_t *target);

#endif
