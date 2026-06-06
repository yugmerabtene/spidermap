#include "spidermap/bloom_filter.h"
#include "spidermap/hash.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

sp_err_t sp_bloom_init(sp_bloom_filter_t *bf, size_t expected_items, double fp_rate) {
    if (!bf || expected_items == 0 || fp_rate <= 0 || fp_rate >= 1) return SP_ERR_INVAL;
    memset(bf, 0, sizeof(*bf));
    double ln2 = log(2.0);
    bf->bit_count = (size_t)(-(double)expected_items * log(fp_rate) / (ln2 * ln2));
    if (bf->bit_count < 8) bf->bit_count = 8;
    bf->num_hashes = (uint32_t)((double)bf->bit_count / (double)expected_items * ln2);
    if (bf->num_hashes < 1) bf->num_hashes = 1;
    bf->byte_count = (bf->bit_count + 7) / 8;
    bf->bits = (uint8_t *)calloc(bf->byte_count, 1);
    if (!bf->bits) return SP_ERR_NOMEM;
    return SP_OK;
}

void sp_bloom_destroy(sp_bloom_filter_t *bf) {
    if (bf) { free(bf->bits); memset(bf, 0, sizeof(*bf)); }
}

void sp_bloom_add(sp_bloom_filter_t *bf, const void *data, size_t len) {
    if (!bf || !data || !bf->bits) return;
    for (uint32_t i = 0; i < bf->num_hashes; i++) {
        uint32_t h = sp_hash_murmur3(data, len, i);
        size_t bit = h % bf->bit_count;
        bf->bits[bit / 8] |= (uint8_t)(1 << (bit % 8));
    }
    bf->count++;
}

bool sp_bloom_check(const sp_bloom_filter_t *bf, const void *data, size_t len) {
    if (!bf || !data || !bf->bits) return false;
    for (uint32_t i = 0; i < bf->num_hashes; i++) {
        uint32_t h = sp_hash_murmur3(data, len, i);
        size_t bit = h % bf->bit_count;
        if (!(bf->bits[bit / 8] & (1 << (bit % 8)))) return false;
    }
    return true;
}

void sp_bloom_clear(sp_bloom_filter_t *bf) {
    if (bf && bf->bits) { memset(bf->bits, 0, bf->byte_count); bf->count = 0; }
}

size_t sp_bloom_count(const sp_bloom_filter_t *bf) { return bf ? bf->count : 0; }

double sp_bloom_fp_rate(const sp_bloom_filter_t *bf) {
    if (!bf || bf->bit_count == 0) return 1.0;
    double k = (double)bf->num_hashes;
    double m = (double)bf->bit_count;
    double n = (double)bf->count;
    return pow(1.0 - exp(-k * n / m), k);
}
