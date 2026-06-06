#include "spidermap/idle_scan.h"
#include <stdlib.h>
#include <string.h>

sp_err_t sp_idle_scan_init(sp_ctx_t * ctx) {
    (void)0;
    (void)ctx;
    return SP_OK;
}

sp_err_t sp_idle_scan_execute(sp_ctx_t * ctx, const sp_target_t * target) {
    (void)0;
    (void)ctx;
    (void)target;
    return SP_OK;
}

sp_err_t sp_idle_scan_cleanup(sp_ctx_t * ctx) {
    (void)0;
    (void)ctx;
    return SP_OK;
}

sp_err_t sp_idle_probe_zombie(sp_ctx_t * ctx, uint32_t zombie_ip, uint16_t * ip_id_out) {
    (void)0;
    (void)ctx;
    (void)zombie_ip;
    (void)ip_id_out;
    return SP_OK;
}

sp_err_t sp_idle_check_zombie(sp_ctx_t * ctx, uint32_t zombie_ip, int16_t * ipid_diff_out) {
    (void)0;
    (void)ctx;
    (void)zombie_ip;
    (void)ipid_diff_out;
    return SP_OK;
}
