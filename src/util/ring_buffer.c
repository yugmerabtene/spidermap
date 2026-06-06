#include "spidermap/ring_buffer.h"
#include <stdlib.h>
#include <string.h>

sp_err_t sp_ring_init(sp_ring_buffer_t *rb, size_t capacity) {
    if (!rb) return SP_ERR_INVAL;
    size_t cap = 1;
    while (cap < capacity) cap <<= 1;
    rb->items = (void **)calloc(cap, sizeof(void *));
    if (!rb->items) return SP_ERR_NOMEM;
    rb->capacity = cap;
    rb->mask = cap - 1;
    atomic_init(&rb->head, 0);
    atomic_init(&rb->tail, 0);
    return SP_OK;
}

void sp_ring_destroy(sp_ring_buffer_t *rb) {
    if (!rb) return;
    free(rb->items);
    rb->items = NULL;
    rb->capacity = 0;
}

sp_err_t sp_ring_push(sp_ring_buffer_t *rb, void *item) {
    if (!rb || !rb->items) return SP_ERR_INVAL;
    size_t h = atomic_load_explicit(&rb->head, memory_order_relaxed);
    size_t t = atomic_load_explicit(&rb->tail, memory_order_acquire);
    if (h - t >= rb->capacity) return SP_ERR_OVERFLOW;
    rb->items[h & rb->mask] = item;
    atomic_store_explicit(&rb->head, h + 1, memory_order_release);
    return SP_OK;
}

sp_err_t sp_ring_pop(sp_ring_buffer_t *rb, void **item) {
    if (!rb || !item || !rb->items) return SP_ERR_INVAL;
    size_t t = atomic_load_explicit(&rb->tail, memory_order_relaxed);
    size_t h = atomic_load_explicit(&rb->head, memory_order_acquire);
    if (t >= h) return SP_ERR_AGAIN;
    *item = rb->items[t & rb->mask];
    atomic_store_explicit(&rb->tail, t + 1, memory_order_release);
    return SP_OK;
}

bool sp_ring_empty(const sp_ring_buffer_t *rb) {
    if (!rb) return true;
    size_t h = atomic_load_explicit(&rb->head, memory_order_acquire);
    size_t t = atomic_load_explicit(&rb->tail, memory_order_acquire);
    return t >= h;
}

size_t sp_ring_size(const sp_ring_buffer_t *rb) {
    if (!rb) return 0;
    size_t h = atomic_load_explicit(&rb->head, memory_order_acquire);
    size_t t = atomic_load_explicit(&rb->tail, memory_order_acquire);
    return h >= t ? h - t : 0;
}
