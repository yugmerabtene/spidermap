#include "spidermap/topology.h"
#include "spidermap/types.h"

#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

static bool sp_topo_is_router(const sp_host_result_t *host) {
    if (!host) return false;

    for (size_t i = 0; i < host->port_count; i++) {
        if (host->ports[i].port == 179 || host->ports[i].port == 520)
            return true;
    }

    if (host->distance == 1 && host->is_up) return true;

    return false;
}

static bool sp_topo_is_switch(const sp_host_result_t *host) {
    if (!host) return false;

    for (size_t i = 0; i < host->port_count; i++) {
        if (host->ports[i].port == 161 || host->ports[i].port == 23)
            return true;
    }

    return false;
}

static sp_topo_node_type_t sp_topo_classify(const sp_host_result_t *host) {
    if (sp_topo_is_router(host)) return SP_TOPO_NODE_ROUTER;
    if (sp_topo_is_switch(host)) return SP_TOPO_NODE_SWITCH;
    return SP_TOPO_NODE_HOST;
}

static uint32_t sp_topo_addr_to_u32(const sp_addr_t *addr) {
    if (!addr) return 0;
    if (addr->family == AF_INET) {
        return ntohl(addr->sa.v4.sin_addr.s_addr);
    }
    return 0;
}

sp_err_t sp_topo_mapper_discover(sp_topo_graph_t *g, const sp_scan_result_t *results) {
    if (!g || !results) return SP_ERR_INVAL;

    for (size_t i = 0; i < results->host_count; i++) {
        const sp_host_result_t *host = &results->hosts[i];
        if (!host->is_up) continue;

        sp_topo_node_t node;
        memset(&node, 0, sizeof(node));
        node.addr = host->addr;
        node.type = sp_topo_classify(host);
        node.distance = host->distance;
        node.ttl = host->ports && host->port_count > 0 ? host->ports[0].ttl : 0;

        if (host->hostname[0]) {
            strncpy(node.hostname, host->hostname, SP_MAX_HOSTNAME - 1);
        }

        if (host->has_mac) {
            memcpy(node.mac, host->mac, 6);
            node.has_mac = true;
        }

        if (host->os_name[0]) {
            strncpy(node.os_name, host->os_name, SP_MAX_OS_NAME - 1);
        }

        uint32_t id;
        sp_err_t err = sp_topo_add_node(g, &node, &id);
        if (err != SP_OK) continue;

        if (node.type == SP_TOPO_NODE_ROUTER) {
            g->nodes[id].is_gateway = true;
        }
    }

    return SP_OK;
}

sp_err_t sp_topo_identify_routers(sp_topo_graph_t *g, const sp_scan_result_t *results) {
    if (!g || !results) return SP_ERR_INVAL;

    for (size_t i = 0; i < g->node_count; i++) {
        if (g->nodes[i].type == SP_TOPO_NODE_ROUTER) {
            g->nodes[i].is_gateway = true;
            snprintf(g->nodes[i].label, sizeof(g->nodes[i].label),
                     "Router: %s", g->nodes[i].hostname[0] ? g->nodes[i].hostname : "unknown");
        }
    }

    return SP_OK;
}

sp_err_t sp_topo_identify_switches(sp_topo_graph_t *g, const sp_scan_result_t *results) {
    if (!g || !results) return SP_ERR_INVAL;

    for (size_t i = 0; i < g->node_count; i++) {
        if (g->nodes[i].type == SP_TOPO_NODE_SWITCH) {
            snprintf(g->nodes[i].label, sizeof(g->nodes[i].label),
                     "Switch: %s", g->nodes[i].hostname[0] ? g->nodes[i].hostname : "unknown");
        }
    }

    return SP_OK;
}

sp_err_t sp_topo_map_connections(sp_topo_graph_t *g) {
    if (!g) return SP_ERR_INVAL;

    uint32_t gateway_id = UINT32_MAX;
    for (size_t i = 0; i < g->node_count; i++) {
        if (g->nodes[i].is_gateway) {
            gateway_id = g->nodes[i].id;
            break;
        }
    }

    if (gateway_id == UINT32_MAX) return SP_OK;

    for (size_t i = 0; i < g->node_count; i++) {
        if (g->nodes[i].id == gateway_id) continue;

        uint32_t edge_id;
        sp_topo_add_edge(g, gateway_id, g->nodes[i].id,
                          SP_TOPO_EDGE_WIRED, 1.0, &edge_id);
    }

    return SP_OK;
}

sp_err_t sp_topo_detect_segments(sp_topo_graph_t *g) {
    if (!g) return SP_ERR_INVAL;

    for (size_t i = 0; i < g->node_count; i++) {
        uint32_t ip = sp_topo_addr_to_u32(&g->nodes[i].addr);
        uint32_t subnet = ip & 0xFFFFFF00;

        int seg_idx = -1;
        for (size_t s = 0; s < g->segment_count; s++) {
            if (g->segments[s].subnet == subnet) {
                seg_idx = (int)s;
                break;
            }
        }

        if (seg_idx < 0) {
            if (g->segment_count >= SP_TOPO_MAX_SEGMENTS) continue;
            seg_idx = (int)g->segment_count;
            sp_topo_segment_t *seg = &g->segments[seg_idx];
            memset(seg, 0, sizeof(*seg));
            seg->id = (uint32_t)seg_idx;
            seg->subnet = subnet;
            seg->prefix = 24;
            seg->node_capacity = 64;
            seg->node_ids = calloc(seg->node_capacity, sizeof(uint32_t));
            if (!seg->node_ids) continue;
            snprintf(seg->label, sizeof(seg->label), "Segment %u", seg->id);
            g->segment_count++;
        }

        sp_topo_segment_t *seg = &g->segments[seg_idx];
        if (seg->node_count < seg->node_capacity) {
            seg->node_ids[seg->node_count++] = g->nodes[i].id;
        }
        g->nodes[i].segment_id = seg->id;
    }

    return SP_OK;
}

const char *sp_topo_node_type_str(sp_topo_node_type_t t) {
    switch (t) {
        case SP_TOPO_NODE_HOST:     return "host";
        case SP_TOPO_NODE_ROUTER:   return "router";
        case SP_TOPO_NODE_SWITCH:   return "switch";
        case SP_TOPO_NODE_FIREWALL: return "firewall";
        case SP_TOPO_NODE_CLOUD:    return "cloud";
        case SP_TOPO_NODE_UNKNOWN:  return "unknown";
        default:                    return "unknown";
    }
}

const char *sp_topo_edge_type_str(sp_topo_edge_type_t t) {
    switch (t) {
        case SP_TOPO_EDGE_WIRED:    return "wired";
        case SP_TOPO_EDGE_WIRELESS: return "wireless";
        case SP_TOPO_EDGE_VIRTUAL:  return "virtual";
        case SP_TOPO_EDGE_TUNNEL:   return "tunnel";
        default:                    return "unknown";
    }
}
