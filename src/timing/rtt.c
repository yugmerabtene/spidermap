#include "spidermap/timing.h"

sp_err_t sp_rtt_standalone_init(sp_rtt_t *rtt, double initial_ms, double min_ms, double max_ms) {
    return sp_rtt_init(rtt, initial_ms, min_ms, max_ms);
}

void sp_rtt_standalone_update(sp_rtt_t *rtt, double sample_ms) {
    sp_rtt_update(rtt, sample_ms);
}

double sp_rtt_standalone_timeout(const sp_rtt_t *rtt) {
    return sp_rtt_timeout(rtt);
}

double sp_rtt_standalone_srtt(const sp_rtt_t *rtt) {
    return sp_rtt_srtt(rtt);
}
