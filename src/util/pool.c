#include "spidermap/pool.h"
#include <stdlib.h>
#include <string.h>

sp_err_t sp_pool_init(sp_pool_t *pool, size_t obj_size, size_t block_size) {
    if (!pool) return SP_ERR_INVAL;
    memset(pool, 0, sizeof(*pool));
    pool->obj_size = obj_size;
    pool->block_size = block_size ? block_size : SP_POOL_BLOCK_SIZE;
    pool->objs_per_block = pool->block_size / (obj_size + sizeof(sp_pool_free_node_t));
    if (pool->objs_per_block == 0) pool->objs_per_block = 1;
    pthread_mutex_init(&pool->lock, NULL);
    return SP_OK;
}

void *sp_pool_alloc(sp_pool_t *pool) {
    if (!pool) return NULL;
    pthread_mutex_lock(&pool->lock);
    if (pool->free_list) {
        sp_pool_free_node_t *n = pool->free_list;
        pool->free_list = n->next;
        pool->total_free--;
        pthread_mutex_unlock(&pool->lock);
        return n;
    }
    sp_pool_block_t *blk = (sp_pool_block_t *)malloc(sizeof(sp_pool_block_t) + pool->block_size);
    if (!blk) { pthread_mutex_unlock(&pool->lock); return NULL; }
    blk->next = pool->blocks;
    blk->used = 0;
    blk->capacity = pool->block_size;
    pool->blocks = blk;
    char *p = blk->data + blk->used;
    blk->used += pool->obj_size;
    pool->total_alloc++;
    pthread_mutex_unlock(&pool->lock);
    return p;
}

void sp_pool_free(sp_pool_t *pool, void *ptr) {
    if (!pool || !ptr) return;
    pthread_mutex_lock(&pool->lock);
    sp_pool_free_node_t *n = (sp_pool_free_node_t *)ptr;
    n->next = pool->free_list;
    pool->free_list = n;
    pool->total_free++;
    pthread_mutex_unlock(&pool->lock);
}

void sp_pool_destroy(sp_pool_t *pool) {
    if (!pool) return;
    sp_pool_block_t *b = pool->blocks;
    while (b) { sp_pool_block_t *next = b->next; free(b); b = next; }
    pthread_mutex_destroy(&pool->lock);
    memset(pool, 0, sizeof(*pool));
}

size_t sp_pool_usage(const sp_pool_t *pool) {
    return pool ? pool->total_alloc - pool->total_free : 0;
}
