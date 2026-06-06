#include "spidermap/timing.h"

sp_err_t sp_rate_standalone_init(sp_rate_limit_t *rl, uint32_t min_pps, uint32_t max_pps) {
    return sp_rate_init(rl, min_pps, max_pps);
}

bool sp_rate_standalone_allow(sp_rate_limit_t *rl) {
    return sp_rate_allow(rl);
}

void sp_rate_standalone_adjust(sp_rate_limit_t *rl, int64_t now_us) {
    sp_rate_adjust(rl, now_us);
}

uint32_t sp_rate_standalone_current(const sp_rate_limit_t *rl) {
    return sp_rate_current(rl);
}
