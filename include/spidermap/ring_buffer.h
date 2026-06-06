#ifndef SPIDERMAP_RING_BUFFER_H
#define SPIDERMAP_RING_BUFFER_H

#include "types.h"
#include <stdatomic.h>

typedef struct {
    void **items;
    size_t capacity;
    size_t mask;
    atomic_size_t head;
    atomic_size_t tail;
} sp_ring_buffer_t;

sp_err_t sp_ring_init(sp_ring_buffer_t *rb, size_t capacity);
void     sp_ring_destroy(sp_ring_buffer_t *rb);
sp_err_t sp_ring_push(sp_ring_buffer_t *rb, void *item);
sp_err_t sp_ring_pop(sp_ring_buffer_t *rb, void **item);
bool     sp_ring_empty(const sp_ring_buffer_t *rb);
size_t   sp_ring_size(const sp_ring_buffer_t *rb);

#endif
