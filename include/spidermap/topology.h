#ifndef SPIDERMAP_TOPOLOGY_H
#define SPIDERMAP_TOPOLOGY_H

#include "types.h"

#define SP_TOPO_MAX_NODES      4096
#define SP_TOPO_MAX_EDGES      16384
#define SP_TOPO_MAX_NEIGHBORS  256
#define SP_TOPO_MAX_SEGMENTS   64

typedef enum {
    SP_TOPO_NODE_HOST    = 0,
    SP_TOPO_NODE_ROUTER  = 1,
    SP_TOPO_NODE_SWITCH  = 2,
    SP_TOPO_NODE_FIREWALL= 3,
    SP_TOPO_NODE_CLOUD   = 4,
    SP_TOPO_NODE_UNKNOWN = 5,
    SP_TOPO_NODE_COUNT   = 6
} sp_topo_node_type_t;

typedef enum {
    SP_TOPO_EDGE_WIRED    = 0,
    SP_TOPO_EDGE_WIRELESS = 1,
    SP_TOPO_EDGE_VIRTUAL  = 2,
    SP_TOPO_EDGE_TUNNEL   = 3,
    SP_TOPO_EDGE_COUNT    = 4
} sp_topo_edge_type_t;

typedef struct {
    uint32_t            id;
    sp_topo_node_type_t type;
    sp_addr_t           addr;
    char                hostname[SP_MAX_HOSTNAME];
    char                label[64];
    uint8_t             mac[6];
    bool                has_mac;
    uint32_t            ttl;
    int                 distance;
    char                os_name[SP_MAX_OS_NAME];
    char                vendor[64];
    bool                is_gateway;
    uint32_t            segment_id;
} sp_topo_node_t;

typedef struct {
    uint32_t           id;
    uint32_t           src_node;
    uint32_t           dst_node;
    sp_topo_edge_type_t type;
    double             weight;
    int                bandwidth_mbps;
    double             latency_ms;
    bool               active;
} sp_topo_edge_t;

typedef struct {
    uint32_t  id;
    uint32_t  subnet;
    uint8_t   prefix;
    uint32_t *node_ids;
    size_t    node_count;
    size_t    node_capacity;
    char      label[64];
} sp_topo_segment_t;

typedef struct {
    sp_topo_node_t  nodes[SP_TOPO_MAX_NODES];
    size_t          node_count;
    sp_topo_edge_t  edges[SP_TOPO_MAX_EDGES];
    size_t          edge_count;
    sp_topo_segment_t segments[SP_TOPO_MAX_SEGMENTS];
    size_t          segment_count;
    bool            finalized;
} sp_topo_graph_t;

typedef struct {
    uint32_t *path;
    size_t    length;
    double    total_weight;
} sp_topo_path_t;

sp_err_t sp_topo_graph_init(sp_topo_graph_t *g);
void     sp_topo_graph_destroy(sp_topo_graph_t *g);

sp_err_t sp_topo_add_node(sp_topo_graph_t *g, const sp_topo_node_t *node, uint32_t *id);
sp_err_t sp_topo_add_edge(sp_topo_graph_t *g, uint32_t src, uint32_t dst,
                           sp_topo_edge_type_t type, double weight, uint32_t *id);
sp_err_t sp_topo_remove_node(sp_topo_graph_t *g, uint32_t id);
sp_err_t sp_topo_remove_edge(sp_topo_graph_t *g, uint32_t id);

const sp_topo_node_t *sp_topo_get_node(const sp_topo_graph_t *g, uint32_t id);
const sp_topo_edge_t *sp_topo_get_edge(const sp_topo_graph_t *g, uint32_t id);
size_t sp_topo_node_count(const sp_topo_graph_t *g);
size_t sp_topo_edge_count(const sp_topo_graph_t *g);

sp_err_t sp_topo_find_node_by_addr(const sp_topo_graph_t *g, const sp_addr_t *addr, uint32_t *id);
sp_err_t sp_topo_find_node_by_hostname(const sp_topo_graph_t *g, const char *hostname, uint32_t *id);
sp_err_t sp_topo_get_neighbors(const sp_topo_graph_t *g, uint32_t node_id,
                                uint32_t *neighbors, size_t *count);

sp_err_t sp_topo_shortest_path(const sp_topo_graph_t *g, uint32_t src, uint32_t dst,
                                sp_topo_path_t *path);
void     sp_topo_path_free(sp_topo_path_t *path);

sp_err_t sp_topo_mapper_discover(sp_topo_graph_t *g, const sp_scan_result_t *results);
sp_err_t sp_topo_identify_routers(sp_topo_graph_t *g, const sp_scan_result_t *results);
sp_err_t sp_topo_identify_switches(sp_topo_graph_t *g, const sp_scan_result_t *results);
sp_err_t sp_topo_map_connections(sp_topo_graph_t *g);
sp_err_t sp_topo_detect_segments(sp_topo_graph_t *g);

sp_err_t sp_topo_export_dot(const sp_topo_graph_t *g, const char *path);
sp_err_t sp_topo_export_json(const sp_topo_graph_t *g, const char *path);

const char *sp_topo_node_type_str(sp_topo_node_type_t t);
const char *sp_topo_edge_type_str(sp_topo_edge_type_t t);

#endif
