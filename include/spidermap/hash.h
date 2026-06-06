#ifndef SPIDERMAP_HASH_H
#define SPIDERMAP_HASH_H

#include "types.h"

uint32_t sp_hash_fnv1a(const void *data, size_t len);
uint32_t sp_hash_murmur3(const void *key, size_t len, uint32_t seed);
uint32_t sp_hash_string(const char *str);
uint32_t sp_hash_int(uint32_t key);
uint64_t sp_hash_int64(uint64_t key);
uint32_t sp_hash_pair(uint32_t a, uint32_t b);

typedef struct sp_hash_entry {
    uint32_t hash;
    uint32_t key_len;
    void *key;
    void *value;
    struct sp_hash_entry *next;
} sp_hash_entry_t;

typedef struct {
    sp_hash_entry_t **buckets;
    size_t capacity;
    size_t count;
    uint32_t seed;
} sp_hash_table_t;

sp_err_t sp_hashtable_init(sp_hash_table_t *ht, size_t capacity);
void     sp_hashtable_destroy(sp_hash_table_t *ht);
sp_err_t sp_hashtable_set(sp_hash_table_t *ht, const void *key, size_t key_len, void *value);
void    *sp_hashtable_get(const sp_hash_table_t *ht, const void *key, size_t key_len);
sp_err_t sp_hashtable_del(sp_hash_table_t *ht, const void *key, size_t key_len);
size_t   sp_hashtable_count(const sp_hash_table_t *ht);

#endif
