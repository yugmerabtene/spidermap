#ifndef SPIDERMAP_SRC_INTERNAL_H
#define SPIDERMAP_SRC_INTERNAL_H

#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/scanner.h"
#include "spidermap/engine.h"
#include "spidermap/target.h"
#include "spidermap/permutation.h"
#include "spidermap/timing.h"
#include "internal/spidermap_internal.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef enum {
    SP_STATE_IDLE = 0,
    SP_STATE_INITIALIZED,
    SP_STATE_RUNNING,
    SP_STATE_STOPPING,
    SP_STATE_DONE,
    SP_STATE_ERROR
} sp_scan_state_enum_t;

#endif
