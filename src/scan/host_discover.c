#include "spidermap/host_discover.h"
#include <stdlib.h>
#include <string.h>

sp_err_t sp_host_discover_init(sp_ctx_t * ctx) {
    (void)0;
    (void)ctx;
    return SP_OK;
}

sp_err_t sp_host_discover_execute(sp_ctx_t * ctx, const sp_target_t * target) {
    (void)0;
    (void)ctx;
    (void)target;
    return SP_OK;
}

sp_err_t sp_host_discover_cleanup(sp_ctx_t * ctx) {
    (void)0;
    (void)ctx;
    return SP_OK;
}

sp_err_t sp_arp_discover(sp_ctx_t * ctx, const sp_target_t * target) {
    (void)0;
    (void)ctx;
    (void)target;
    return SP_OK;
}

sp_err_t sp_icmp_discover(sp_ctx_t * ctx, const sp_target_t * target) {
    (void)0;
    (void)ctx;
    (void)target;
    return SP_OK;
}

sp_err_t sp_tcp_syn_discover(sp_ctx_t * ctx, const sp_target_t * target) {
    (void)0;
    (void)ctx;
    (void)target;
    return SP_OK;
}

sp_err_t sp_udp_discover(sp_ctx_t * ctx, const sp_target_t * target) {
    (void)0;
    (void)ctx;
    (void)target;
    return SP_OK;
}

bool sp_host_is_up(const sp_target_t * target) {
    return false;
}

bool sp_host_is_local(const sp_target_t * target) {
    return false;
}
