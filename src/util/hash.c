#include "spidermap/hash.h"
#include <stdlib.h>
#include <string.h>

uint32_t sp_hash_fnv1a(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 0x01000193u;
    }
    return h;
}

uint32_t sp_hash_murmur3(const void *key, size_t len, uint32_t seed) {
    const uint8_t *data = (const uint8_t *)key;
    const size_t nblocks = len / 4;
    uint32_t h1 = seed;
    const uint32_t c1 = 0xcc9e2d51u;
    const uint32_t c2 = 0x1b873593u;

    const uint32_t *blocks = (const uint32_t *)(data);
    for (size_t i = 0; i < nblocks; i++) {
        uint32_t k1;
        memcpy(&k1, &blocks[i], sizeof(k1));
        k1 *= c1;
        k1 = (k1 << 15) | (k1 >> 17);
        k1 *= c2;
        h1 ^= k1;
        h1 = (h1 << 13) | (h1 >> 19);
        h1 = h1 * 5 + 0xe6546b64u;
    }

    const uint8_t *tail = data + nblocks * 4;
    uint32_t k1 = 0;
    switch (len & 3) {
        case 3: k1 ^= (uint32_t)tail[2] << 16; /* fall through */
        case 2: k1 ^= (uint32_t)tail[1] << 8;  /* fall through */
        case 1: k1 ^= (uint32_t)tail[0];
                k1 *= c1;
                k1 = (k1 << 15) | (k1 >> 17);
                k1 *= c2;
                h1 ^= k1;
    }

    h1 ^= (uint32_t)len;
    h1 ^= h1 >> 16;
    h1 *= 0x85ebca6bu;
    h1 ^= h1 >> 13;
    h1 *= 0xc2b2ae35u;
    h1 ^= h1 >> 16;

    return h1;
}

uint32_t sp_hash_string(const char *str) {
    if (!str) return 0;
    size_t len = strlen(str);
    return sp_hash_murmur3(str, len, SP_HASH_SEED);
}

uint32_t sp_hash_int(uint32_t key) {
    key = ((key >> 16) ^ key) * 0x45d9f3bu;
    key = ((key >> 16) ^ key) * 0x45d9f3bu;
    key = (key >> 16) ^ key;
    return key;
}

uint64_t sp_hash_int64(uint64_t key) {
    key = (~key) + (key << 21);
    key = key ^ (key >> 24);
    key = (key + (key << 3)) + (key << 8);
    key = key ^ (key >> 14);
    key = (key + (key << 2)) + (key << 4);
    key = key ^ (key >> 28);
    key = key + (key << 31);
    return key;
}

uint32_t sp_hash_pair(uint32_t a, uint32_t b) {
    uint32_t h = a ^ (b + 0x9e3779b9u + (a << 6) + (a >> 2));
    return sp_hash_int(h);
}

static sp_err_t hashtable_resize(sp_hash_table_t *ht, size_t new_cap) {
    sp_hash_entry_t **new_buckets = (sp_hash_entry_t **)calloc(new_cap, sizeof(sp_hash_entry_t *));
    if (!new_buckets) return SP_ERR_NOMEM;

    for (size_t i = 0; i < ht->capacity; i++) {
        sp_hash_entry_t *e = ht->buckets[i];
        while (e) {
            sp_hash_entry_t *next = e->next;
            size_t idx = e->hash & (new_cap - 1);
            e->next = new_buckets[idx];
            new_buckets[idx] = e;
            e = next;
        }
    }

    free(ht->buckets);
    ht->buckets = new_buckets;
    ht->capacity = new_cap;
    return SP_OK;
}

sp_err_t sp_hashtable_init(sp_hash_table_t *ht, size_t capacity) {
    if (!ht) return SP_ERR_INVAL;
    if (capacity == 0) capacity = 64;

    size_t c = 1;
    while (c < capacity) c <<= 1;

    ht->buckets = (sp_hash_entry_t **)calloc(c, sizeof(sp_hash_entry_t *));
    if (!ht->buckets) return SP_ERR_NOMEM;

    ht->capacity = c;
    ht->count = 0;
    ht->seed = SP_HASH_SEED;
    return SP_OK;
}

void sp_hashtable_destroy(sp_hash_table_t *ht) {
    if (!ht || !ht->buckets) return;

    for (size_t i = 0; i < ht->capacity; i++) {
        sp_hash_entry_t *e = ht->buckets[i];
        while (e) {
            sp_hash_entry_t *next = e->next;
            free(e->key);
            free(e);
            e = next;
        }
    }
    free(ht->buckets);
    memset(ht, 0, sizeof(*ht));
}

sp_err_t sp_hashtable_set(sp_hash_table_t *ht, const void *key, size_t key_len, void *value) {
    if (!ht || !key) return SP_ERR_INVAL;

    if (ht->count >= ht->capacity * 3 / 4) {
        sp_err_t r = hashtable_resize(ht, ht->capacity * 2);
        if (r != SP_OK) return r;
    }

    uint32_t h = sp_hash_murmur3(key, key_len, ht->seed);
    size_t idx = h & (ht->capacity - 1);

    sp_hash_entry_t *e = ht->buckets[idx];
    while (e) {
        if (e->hash == h && e->key_len == key_len && memcmp(e->key, key, key_len) == 0) {
            e->value = value;
            return SP_OK;
        }
        e = e->next;
    }

    sp_hash_entry_t *ne = (sp_hash_entry_t *)malloc(sizeof(sp_hash_entry_t));
    if (!ne) return SP_ERR_NOMEM;

    ne->key = malloc(key_len);
    if (!ne->key) { free(ne); return SP_ERR_NOMEM; }
    memcpy(ne->key, key, key_len);

    ne->hash = h;
    ne->key_len = (uint32_t)key_len;
    ne->value = value;
    ne->next = ht->buckets[idx];
    ht->buckets[idx] = ne;
    ht->count++;

    return SP_OK;
}

void *sp_hashtable_get(const sp_hash_table_t *ht, const void *key, size_t key_len) {
    if (!ht || !key || !ht->buckets) return NULL;

    uint32_t h = sp_hash_murmur3(key, key_len, ht->seed);
    size_t idx = h & (ht->capacity - 1);

    sp_hash_entry_t *e = ht->buckets[idx];
    while (e) {
        if (e->hash == h && e->key_len == key_len && memcmp(e->key, key, key_len) == 0)
            return e->value;
        e = e->next;
    }
    return NULL;
}

sp_err_t sp_hashtable_del(sp_hash_table_t *ht, const void *key, size_t key_len) {
    if (!ht || !key || !ht->buckets) return SP_ERR_INVAL;

    uint32_t h = sp_hash_murmur3(key, key_len, ht->seed);
    size_t idx = h & (ht->capacity - 1);

    sp_hash_entry_t **pp = &ht->buckets[idx];
    while (*pp) {
        sp_hash_entry_t *e = *pp;
        if (e->hash == h && e->key_len == key_len && memcmp(e->key, key, key_len) == 0) {
            *pp = e->next;
            free(e->key);
            free(e);
            ht->count--;
            return SP_OK;
        }
        pp = &e->next;
    }
    return SP_ERR_NOTFOUND;
}

size_t sp_hashtable_count(const sp_hash_table_t *ht) {
    return ht ? ht->count : 0;
}
