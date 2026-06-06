#include "spidermap/core.h"
#include "internal/spidermap_internal.h"
sp_err_t sp_init(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_scan_start(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_scan_stop(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_scan_wait(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
bool sp_scan_running(const sp_ctx_t *ctx) { (void)ctx; return false; }
double sp_scan_progress(const sp_ctx_t *ctx) { (void)ctx; return 0.0; }
const sp_scan_result_t *sp_get_results(const sp_ctx_t *ctx) { (void)ctx; return NULL; }
sp_err_t sp_scan_run(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
uint64_t sp_packets_sent(const sp_ctx_t *ctx) { (void)ctx; return 0; }
uint64_t sp_packets_received(const sp_ctx_t *ctx) { (void)ctx; return 0; }
uint64_t sp_hosts_scanned(const sp_ctx_t *ctx) { (void)ctx; return 0; }
uint64_t sp_hosts_up(const sp_ctx_t *ctx) { (void)ctx; return 0; }
uint64_t sp_ports_open(const sp_ctx_t *ctx) { (void)ctx; return 0; }
double sp_pps(const sp_ctx_t *ctx) { (void)ctx; return 0.0; }
sp_err_t sp_push_start(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_push_stop(sp_ctx_t *ctx) { (void)ctx; return SP_OK; }
sp_err_t sp_plugin_load_all(sp_ctx_t *ctx, const char *name) { (void)ctx; (void)name; return SP_OK; }
sp_err_t sp_plugin_unload_all(sp_ctx_t *ctx, const char *name) { (void)ctx; (void)name; return SP_OK; }
sp_err_t sp_plugin_list(sp_ctx_t *ctx, const char **names, size_t *count) { (void)ctx; (void)names; (void)count; return SP_OK; }
void sp_free_results(sp_scan_result_t *result) { (void)result; }

#include <time.h>

int64_t sp_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

void sp_sleep_us(int64_t us) {
    if (us <= 0) return;
    struct timespec ts;
    ts.tv_sec = us / 1000000;
    ts.tv_nsec = (us % 1000000) * 1000;
    nanosleep(&ts, NULL);
}

uint16_t sp_internet_checksum(const void *data, size_t len) {
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len == 1) { uint16_t last = 0; *(uint8_t *)&last = *(const uint8_t *)p; sum += last; }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

sp_err_t sp_target_add_result(sp_target_t *target, const sp_port_result_t *result) {
    (void)target; (void)result; return SP_OK;
}

sp_err_t sp_target_add_port(sp_target_t *target, uint16_t port) {
    (void)target; (void)port; return SP_OK;
}

void sp_target_destroy_impl(sp_target_t *target) { (void)target; }
sp_target_t *sp_target_create_impl(void) { return NULL; }
