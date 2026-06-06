#ifndef SPIDERMAP_BLOOM_FILTER_H
#define SPIDERMAP_BLOOM_FILTER_H

#include "types.h"

typedef struct {
    uint8_t *bits;
    size_t   bit_count;
    size_t   byte_count;
    uint32_t num_hashes;
    size_t   count;
} sp_bloom_filter_t;

sp_err_t sp_bloom_init(sp_bloom_filter_t *bf, size_t expected_items, double fp_rate);
void     sp_bloom_destroy(sp_bloom_filter_t *bf);
void     sp_bloom_add(sp_bloom_filter_t *bf, const void *data, size_t len);
bool     sp_bloom_check(const sp_bloom_filter_t *bf, const void *data, size_t len);
void     sp_bloom_clear(sp_bloom_filter_t *bf);
size_t   sp_bloom_count(const sp_bloom_filter_t *bf);
double   sp_bloom_fp_rate(const sp_bloom_filter_t *bf);

#endif
