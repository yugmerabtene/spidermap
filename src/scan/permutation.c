#include "spidermap/permutation.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static uint32_t sp_perm_round(uint32_t val, uint32_t key, int round) {
    uint32_t x = val ^ key;
    x = ((x >> 16) ^ x) * 0x45d9f3bU;
    x = ((x >> 16) ^ x) * (0x45d9f3bU + (uint32_t)round * 0x1234567U);
    x = (x >> 16) ^ x;
    return x;
}

static uint64_t sp_perm_encrypt(const sp_permutation_t *perm, uint64_t plaintext) {
    uint32_t half = perm->half_bits;
    uint32_t mask = perm->half_mask;
    uint32_t left = (uint32_t)(plaintext >> half) & mask;
    uint32_t right = (uint32_t)(plaintext) & mask;
    for (int i = 0; i < SP_PERM_ROUNDS; i++) {
        uint32_t new_right = left ^ sp_perm_round(right, perm->key[i % SP_PERM_KEY_WORDS], i);
        left = right;
        right = new_right;
    }
    return ((uint64_t)left << half) | (uint64_t)right;
}

static uint32_t sp_next_pow2_bits(uint64_t n) {
    uint32_t bits = 0;
    uint64_t v = 1;
    while (v < n && bits < 32) { v <<= 1; bits++; }
    if (bits == 0) bits = 1;
    return bits;
}

sp_err_t sp_perm_init(sp_permutation_t *perm, uint64_t total, uint32_t seed) {
    if (!perm || total == 0) return SP_ERR_INVAL;
    memset(perm, 0, sizeof(*perm));
    perm->range = total;
    perm->total = total;
    perm->index = 0;
    perm->shard_index = 0;
    perm->shard_total = 1;
    uint32_t block_bits = sp_next_pow2_bits(total);
    if (block_bits % 2 != 0) block_bits++;
    if (block_bits < 2) block_bits = 2;
    perm->block_bits = block_bits;
    perm->half_bits = block_bits / 2;
    perm->half_mask = (1U << perm->half_bits) - 1;
    perm->block_range = (uint64_t)1 << block_bits;
    perm->key[0] = seed;
    perm->key[1] = seed ^ 0xA5A5A5A5U;
    perm->key[2] = seed ^ 0x5A5A5A5AU;
    perm->key[3] = seed ^ 0xDEADBEEFU;
    return SP_OK;
}

sp_err_t sp_perm_init_shard(sp_permutation_t *perm, uint64_t total, uint32_t seed,
                            uint32_t shard_idx, uint32_t shard_count) {
    sp_err_t err = sp_perm_init(perm, total, seed);
    if (err != SP_OK) return err;
    if (shard_count == 0 || shard_idx >= shard_count) return SP_ERR_INVAL;
    perm->shard_index = shard_idx;
    perm->shard_total = shard_count;
    uint64_t shard_total = total / shard_count;
    if (shard_idx < total % shard_count) shard_total++;
    perm->total = shard_total;
    perm->index = 0;
    return SP_OK;
}

uint64_t sp_perm_map(const sp_permutation_t *perm, uint64_t index) {
    if (!perm || index >= perm->block_range) return index;
    uint64_t effective = index;
    if (perm->shard_total > 1) {
        effective = index * perm->shard_total + perm->shard_index;
        if (effective >= perm->block_range) effective = index;
    }
    uint64_t mapped = sp_perm_encrypt(perm, effective);
    uint32_t max_iter = 128;
    while (mapped >= perm->range && max_iter-- > 0) {
        mapped = sp_perm_encrypt(perm, mapped);
    }
    if (mapped >= perm->range) return index;
    return mapped;
}

void sp_perm_to_target(const sp_permutation_t *perm, uint64_t mapped,
                       uint64_t total_ips, uint64_t total_ports,
                       uint64_t *ip_idx, uint16_t *port) {
    (void)perm;
    if (!ip_idx || !port || total_ports == 0) return;
    *ip_idx = mapped / total_ports;
    *port = (uint16_t)(mapped % total_ports);
}

sp_err_t sp_perm_save(const sp_permutation_t *perm, const char *path) {
    if (!perm || !path) return SP_ERR_INVAL;
    FILE *f = fopen(path, "w");
    if (!f) return SP_ERR_IO;
    fprintf(f, "SPIDERMAP_PERM_V1\n");
    for (int i = 0; i < SP_PERM_KEY_WORDS; i++)
        fprintf(f, "key[%d]=%u\n", i, perm->key[i]);
    fprintf(f, "range=%llu\n", (unsigned long long)perm->range);
    fprintf(f, "block_bits=%llu\n", (unsigned long long)perm->block_bits);
    fprintf(f, "block_range=%llu\n", (unsigned long long)perm->block_range);
    fprintf(f, "half_bits=%u\n", perm->half_bits);
    fprintf(f, "half_mask=%u\n", perm->half_mask);
    fprintf(f, "index=%llu\n", (unsigned long long)perm->index);
    fprintf(f, "total=%llu\n", (unsigned long long)perm->total);
    fprintf(f, "shard_index=%u\n", perm->shard_index);
    fprintf(f, "shard_total=%u\n", perm->shard_total);
    fclose(f);
    return SP_OK;
}

sp_err_t sp_perm_restore(sp_permutation_t *perm, const char *path) {
    if (!perm || !path) return SP_ERR_INVAL;
    FILE *f = fopen(path, "r");
    if (!f) return SP_ERR_IO;
    char line[256];
    if (!fgets(line, sizeof(line), f) || strncmp(line, "SPIDERMAP_PERM_V1", 17) != 0) {
        fclose(f); return SP_ERR_CRYPTO;
    }
    unsigned long long val;
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        val = strtoull(eq + 1, NULL, 10);
        if (strncmp(line, "key[0]", 6) == 0) perm->key[0] = (uint32_t)val;
        else if (strncmp(line, "key[1]", 6) == 0) perm->key[1] = (uint32_t)val;
        else if (strncmp(line, "key[2]", 6) == 0) perm->key[2] = (uint32_t)val;
        else if (strncmp(line, "key[3]", 6) == 0) perm->key[3] = (uint32_t)val;
        else if (strcmp(line, "range") == 0) perm->range = val;
        else if (strcmp(line, "block_bits") == 0) perm->block_bits = val;
        else if (strcmp(line, "block_range") == 0) perm->block_range = val;
        else if (strcmp(line, "half_bits") == 0) perm->half_bits = (uint32_t)val;
        else if (strcmp(line, "half_mask") == 0) perm->half_mask = (uint32_t)val;
        else if (strcmp(line, "index") == 0) perm->index = val;
        else if (strcmp(line, "total") == 0) perm->total = val;
        else if (strcmp(line, "shard_index") == 0) perm->shard_index = (uint32_t)val;
        else if (strcmp(line, "shard_total") == 0) perm->shard_total = (uint32_t)val;
    }
    fclose(f);
    return SP_OK;
}

void sp_perm_set_index(sp_permutation_t *perm, uint64_t index) {
    if (perm) perm->index = index;
}

uint64_t sp_perm_get_index(const sp_permutation_t *perm) {
    if (!perm) return 0;
    return perm->index;
}

uint64_t sp_perm_total(const sp_permutation_t *perm) {
    if (!perm) return 0;
    return perm->total;
}
