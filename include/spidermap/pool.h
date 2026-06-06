#ifndef SPIDERMAP_POOL_H
#define SPIDERMAP_POOL_H

#include "types.h"
#include <pthread.h>

typedef struct sp_pool_block {
    struct sp_pool_block *next;
    size_t used;
    size_t capacity;
    char data[];
} sp_pool_block_t;

typedef struct sp_pool_free_node {
    struct sp_pool_free_node *next;
} sp_pool_free_node_t;

typedef struct {
    size_t obj_size;
    size_t block_size;
    size_t objs_per_block;
    sp_pool_block_t *blocks;
    sp_pool_free_node_t *free_list;
    size_t total_alloc;
    size_t total_free;
    pthread_mutex_t lock;
} sp_pool_t;

sp_err_t sp_pool_init(sp_pool_t *pool, size_t obj_size, size_t block_size);
void    *sp_pool_alloc(sp_pool_t *pool);
void     sp_pool_free(sp_pool_t *pool, void *ptr);
void     sp_pool_destroy(sp_pool_t *pool);
size_t   sp_pool_usage(const sp_pool_t *pool);

#endif
