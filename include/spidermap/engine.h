#ifndef SPIDERMAP_ENGINE_H
#define SPIDERMAP_ENGINE_H

#include "types.h"
#include "config.h"
#include <pthread.h>
#include <stdatomic.h>

#define SP_ENGINE_MAX_WORKERS 64

typedef struct sp_ring sp_ring_buf_t;

typedef struct {
    pthread_t       sender_thread;
    pthread_t       receiver_thread;
    pthread_t       analyzer_thread;
    atomic_bool     sender_running;
    atomic_bool     receiver_running;
    atomic_bool     analyzer_running;
    atomic_bool     sender_done;
    atomic_bool     receiver_done;
    atomic_bool     analyzer_done;
    atomic_bool     shutdown_requested;
    void           *send_ring;
    void           *recv_ring;
    sp_ctx_t       *ctx;
    uint64_t        send_count;
    uint64_t        recv_count;
    uint64_t        analyze_count;
    pthread_mutex_t stats_mutex;
} sp_engine_t;

sp_err_t sp_engine_create(sp_engine_t **eng, sp_ctx_t *ctx);
void     sp_engine_destroy(sp_engine_t *eng);
sp_err_t sp_engine_start(sp_engine_t *eng);
sp_err_t sp_engine_stop(sp_engine_t *eng);
sp_err_t sp_engine_wait(sp_engine_t *eng);
bool     sp_engine_running(const sp_engine_t *eng);
uint64_t sp_engine_packets_sent(const sp_engine_t *eng);
uint64_t sp_engine_packets_recv(const sp_engine_t *eng);

void *sp_engine_sender_run(void *arg);
void *sp_engine_receiver_run(void *arg);
void *sp_engine_analyzer_run(void *arg);

#endif
