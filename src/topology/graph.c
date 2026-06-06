#include "spidermap/topology.h"
#include "spidermap/types.h"

#include <stdlib.h>
#include <string.h>
#include <float.h>
#include <limits.h>

sp_err_t sp_topo_graph_init(sp_topo_graph_t *g) {
    if (!g) return SP_ERR_INVAL;
    memset(g, 0, sizeof(*g));
    return SP_OK;
}

void sp_topo_graph_destroy(sp_topo_graph_t *g) {
    if (!g) return;

    for (size_t i = 0; i < g->segment_count; i++) {
        free(g->segments[i].node_ids);
        g->segments[i].node_ids = NULL;
    }

    memset(g, 0, sizeof(*g));
}

sp_err_t sp_topo_add_node(sp_topo_graph_t *g, const sp_topo_node_t *node, uint32_t *id) {
    if (!g || !node || !id) return SP_ERR_INVAL;
    if (g->node_count >= SP_TOPO_MAX_NODES) return SP_ERR_OVERFLOW;

    uint32_t new_id = (uint32_t)g->node_count;
    memcpy(&g->nodes[new_id], node, sizeof(*node));
    g->nodes[new_id].id = new_id;
    g->node_count++;

    *id = new_id;
    return SP_OK;
}

sp_err_t sp_topo_add_edge(sp_topo_graph_t *g, uint32_t src, uint32_t dst,
                           sp_topo_edge_type_t type, double weight, uint32_t *id) {
    if (!g || !id) return SP_ERR_INVAL;
    if (src >= g->node_count || dst >= g->node_count) return SP_ERR_INVAL;
    if (g->edge_count >= SP_TOPO_MAX_EDGES) return SP_ERR_OVERFLOW;

    uint32_t new_id = (uint32_t)g->edge_count;
    sp_topo_edge_t *edge = &g->edges[new_id];
    memset(edge, 0, sizeof(*edge));
    edge->id = new_id;
    edge->src_node = src;
    edge->dst_node = dst;
    edge->type = type;
    edge->weight = weight;
    edge->active = true;
    g->edge_count++;

    *id = new_id;
    return SP_OK;
}

sp_err_t sp_topo_remove_node(sp_topo_graph_t *g, uint32_t id) {
    if (!g || id >= g->node_count) return SP_ERR_INVAL;

    for (size_t i = 0; i < g->edge_count; i++) {
        if (g->edges[i].src_node == id || g->edges[i].dst_node == id) {
            g->edges[i].active = false;
        }
    }

    g->nodes[id].type = SP_TOPO_NODE_UNKNOWN;
    return SP_OK;
}

sp_err_t sp_topo_remove_edge(sp_topo_graph_t *g, uint32_t id) {
    if (!g || id >= g->edge_count) return SP_ERR_INVAL;
    g->edges[id].active = false;
    return SP_OK;
}

const sp_topo_node_t *sp_topo_get_node(const sp_topo_graph_t *g, uint32_t id) {
    if (!g || id >= g->node_count) return NULL;
    return &g->nodes[id];
}

const sp_topo_edge_t *sp_topo_get_edge(const sp_topo_graph_t *g, uint32_t id) {
    if (!g || id >= g->edge_count) return NULL;
    return &g->edges[id];
}

size_t sp_topo_node_count(const sp_topo_graph_t *g) {
    if (!g) return 0;
    return g->node_count;
}

size_t sp_topo_edge_count(const sp_topo_graph_t *g) {
    if (!g) return 0;
    return g->edge_count;
}

sp_err_t sp_topo_find_node_by_addr(const sp_topo_graph_t *g, const sp_addr_t *addr, uint32_t *id) {
    if (!g || !addr || !id) return SP_ERR_INVAL;

    for (size_t i = 0; i < g->node_count; i++) {
        if (memcmp(&g->nodes[i].addr, addr, sizeof(sp_addr_t)) == 0) {
            *id = g->nodes[i].id;
            return SP_OK;
        }
    }

    return SP_ERR_NOTFOUND;
}

sp_err_t sp_topo_find_node_by_hostname(const sp_topo_graph_t *g, const char *hostname, uint32_t *id) {
    if (!g || !hostname || !id) return SP_ERR_INVAL;

    for (size_t i = 0; i < g->node_count; i++) {
        if (g->nodes[i].hostname[0] &&
            strcmp(g->nodes[i].hostname, hostname) == 0) {
            *id = g->nodes[i].id;
            return SP_OK;
        }
    }

    return SP_ERR_NOTFOUND;
}

sp_err_t sp_topo_get_neighbors(const sp_topo_graph_t *g, uint32_t node_id,
                                uint32_t *neighbors, size_t *count) {
    if (!g || !neighbors || !count) return SP_ERR_INVAL;
    if (node_id >= g->node_count) return SP_ERR_INVAL;

    size_t n = 0;
    for (size_t i = 0; i < g->edge_count; i++) {
        if (!g->edges[i].active) continue;
        if (g->edges[i].src_node == node_id) {
            if (n < SP_TOPO_MAX_NEIGHBORS) neighbors[n++] = g->edges[i].dst_node;
        } else if (g->edges[i].dst_node == node_id) {
            if (n < SP_TOPO_MAX_NEIGHBORS) neighbors[n++] = g->edges[i].src_node;
        }
    }

    *count = n;
    return SP_OK;
}

sp_err_t sp_topo_shortest_path(const sp_topo_graph_t *g, uint32_t src, uint32_t dst,
                                sp_topo_path_t *path) {
    if (!g || !path) return SP_ERR_INVAL;
    if (src >= g->node_count || dst >= g->node_count) return SP_ERR_INVAL;

    size_t n = g->node_count;
    double *dist = calloc(n, sizeof(double));
    uint32_t *prev = calloc(n, sizeof(uint32_t));
    bool *visited = calloc(n, sizeof(bool));
    if (!dist || !prev || !visited) {
        free(dist); free(prev); free(visited);
        return SP_ERR_NOMEM;
    }

    for (size_t i = 0; i < n; i++) {
        dist[i] = DBL_MAX;
        prev[i] = UINT32_MAX;
    }
    dist[src] = 0.0;

    for (size_t iter = 0; iter < n; iter++) {
        uint32_t u = UINT32_MAX;
        double min_d = DBL_MAX;
        for (size_t i = 0; i < n; i++) {
            if (!visited[i] && dist[i] < min_d) {
                min_d = dist[i];
                u = (uint32_t)i;
            }
        }

        if (u == UINT32_MAX) break;
        visited[u] = true;

        if (u == dst) break;

        for (size_t e = 0; e < g->edge_count; e++) {
            if (!g->edges[e].active) continue;
            uint32_t v = UINT32_MAX;
            if (g->edges[e].src_node == u) v = g->edges[e].dst_node;
            else if (g->edges[e].dst_node == u) v = g->edges[e].src_node;
            if (v == UINT32_MAX) continue;

            double alt = dist[u] + g->edges[e].weight;
            if (alt < dist[v]) {
                dist[v] = alt;
                prev[v] = u;
            }
        }
    }

    if (dist[dst] == DBL_MAX) {
        free(dist); free(prev); free(visited);
        return SP_ERR_NOTFOUND;
    }

    size_t path_len = 0;
    for (uint32_t v = dst; v != UINT32_MAX; v = prev[v]) path_len++;

    path->path = calloc(path_len, sizeof(uint32_t));
    if (!path->path) {
        free(dist); free(prev); free(visited);
        return SP_ERR_NOMEM;
    }

    size_t idx = path_len;
    for (uint32_t v = dst; v != UINT32_MAX; v = prev[v]) {
        path->path[--idx] = v;
    }
    path->length = path_len;
    path->total_weight = dist[dst];

    free(dist);
    free(prev);
    free(visited);
    return SP_OK;
}

void sp_topo_path_free(sp_topo_path_t *path) {
    if (!path) return;
    free(path->path);
    path->path = NULL;
    path->length = 0;
    path->total_weight = 0.0;
}
