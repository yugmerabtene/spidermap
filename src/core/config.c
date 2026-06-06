#include "spidermap/config.h"
#include "internal/spidermap_internal.h"
#include <stdlib.h>
#include <string.h>

sp_ctx_t *sp_create(void) {
    sp_ctx_t *ctx = (sp_ctx_t *)calloc(1, sizeof(sp_ctx_t));
    if (ctx) pthread_mutex_init(&ctx->lock, NULL);
    return ctx;
}

void sp_destroy(sp_ctx_t *ctx) {
    if (!ctx) return;
    pthread_mutex_destroy(&ctx->lock);
    free(ctx);
}

sp_err_t sp_config_default(sp_config_t *cfg) {
    if (!cfg) return SP_ERR_INVAL;
    memset(cfg, 0, sizeof(*cfg));
    cfg->scan_type = SP_SCAN_SYN;
    cfg->scan_mode = SP_MODE_FAST;
    cfg->timing = SP_TIMING_NORMAL;
    cfg->max_parallelism = 256;
    cfg->host_group_max = 64;
    return SP_OK;
}

sp_err_t sp_config_parse(sp_config_t *cfg, int argc, char **argv) {
    (void)cfg; (void)argc; (void)argv; return SP_OK;
}
sp_err_t sp_config_validate(const sp_config_t *cfg) { (void)cfg; return SP_OK; }
sp_err_t sp_config_load_file(sp_config_t *cfg, const char *path) { (void)cfg; (void)path; return SP_OK; }

sp_err_t sp_add_target(sp_ctx_t *ctx, const char *target) { (void)ctx; (void)target; return SP_OK; }
sp_err_t sp_add_target_range(sp_ctx_t *ctx, const char *cidr) { (void)ctx; (void)cidr; return SP_OK; }
sp_err_t sp_add_target_file(sp_ctx_t *ctx, const char *path) { (void)ctx; (void)path; return SP_OK; }
sp_err_t sp_exclude_target(sp_ctx_t *ctx, const char *target) { (void)ctx; (void)target; return SP_OK; }
sp_err_t sp_add_port(sp_ctx_t *ctx, const char *portspec) { (void)ctx; (void)portspec; return SP_OK; }
sp_err_t sp_set_callback_result(sp_ctx_t *ctx, sp_result_callback_t cb, void *ud) { (void)ctx; (void)cb; (void)ud; return SP_OK; }
sp_err_t sp_set_callback_port(sp_ctx_t *ctx, sp_port_callback_t cb, void *ud) { (void)ctx; (void)cb; (void)ud; return SP_OK; }
sp_err_t sp_set_callback_progress(sp_ctx_t *ctx, sp_progress_callback_t cb, void *ud) { (void)ctx; (void)cb; (void)ud; return SP_OK; }
sp_err_t sp_set_callback_log(sp_ctx_t *ctx, sp_log_callback_t cb, void *ud) { (void)ctx; (void)cb; (void)ud; return SP_OK; }
const sp_config_t *sp_get_config(const sp_ctx_t *ctx) { return ctx ? &ctx->config : NULL; }
const char *sp_version(void) { return SP_VERSION_STRING; }
