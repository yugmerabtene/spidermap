#ifndef SPIDERMAP_PERMUTATION_H
#define SPIDERMAP_PERMUTATION_H

#include "types.h"

#define SP_PERM_ROUNDS 4
#define SP_PERM_KEY_WORDS 4

typedef struct {
    uint32_t key[SP_PERM_KEY_WORDS];
    uint64_t range;
    uint64_t block_bits;
    uint64_t block_range;
    uint32_t half_bits;
    uint32_t half_mask;
    uint64_t index;
    uint64_t total;
    uint32_t shard_index;
    uint32_t shard_total;
} sp_permutation_t;

sp_err_t sp_perm_init(sp_permutation_t *perm, uint64_t total, uint32_t seed);
sp_err_t sp_perm_init_shard(sp_permutation_t *perm, uint64_t total, uint32_t seed,
                            uint32_t shard_idx, uint32_t shard_count);
uint64_t sp_perm_map(const sp_permutation_t *perm, uint64_t index);
void     sp_perm_to_target(const sp_permutation_t *perm, uint64_t mapped,
                           uint64_t total_ips, uint64_t total_ports,
                           uint64_t *ip_idx, uint16_t *port);
sp_err_t sp_perm_save(const sp_permutation_t *perm, const char *path);
sp_err_t sp_perm_restore(sp_permutation_t *perm, const char *path);
void     sp_perm_set_index(sp_permutation_t *perm, uint64_t index);
uint64_t sp_perm_get_index(const sp_permutation_t *perm);
uint64_t sp_perm_total(const sp_permutation_t *perm);

#endif
