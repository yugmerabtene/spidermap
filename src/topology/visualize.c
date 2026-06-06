#include "spidermap/topology.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

static const char *sp_topo_node_color(sp_topo_node_type_t type) {
    switch (type) {
        case SP_TOPO_NODE_HOST:     return "#4A90D9";
        case SP_TOPO_NODE_ROUTER:   return "#E74C3C";
        case SP_TOPO_NODE_SWITCH:   return "#F39C12";
        case SP_TOPO_NODE_FIREWALL: return "#8E44AD";
        case SP_TOPO_NODE_CLOUD:    return "#2ECC71";
        case SP_TOPO_NODE_UNKNOWN:  return "#95A5A6";
        default:                    return "#95A5A6";
    }
}

static const char *sp_topo_node_shape(sp_topo_node_type_t type) {
    switch (type) {
        case SP_TOPO_NODE_HOST:     return "ellipse";
        case SP_TOPO_NODE_ROUTER:   return "box3d";
        case SP_TOPO_NODE_SWITCH:   return "diamond";
        case SP_TOPO_NODE_FIREWALL: return "octagon";
        case SP_TOPO_NODE_CLOUD:    return "cloud";
        case SP_TOPO_NODE_UNKNOWN:  return "plaintext";
        default:                    return "plaintext";
    }
}

static void sp_topo_addr_str(const sp_addr_t *addr, char *buf, size_t bufsz) {
    if (!addr || addr->family != AF_INET) {
        snprintf(buf, bufsz, "unknown");
        return;
    }
    struct in_addr a;
    a.s_addr = addr->sa.v4.sin_addr.s_addr;
    inet_ntop(AF_INET, &a, buf, (socklen_t)bufsz);
}

sp_err_t sp_topo_export_dot(const sp_topo_graph_t *g, const char *path) {
    if (!g || !path) return SP_ERR_INVAL;

    FILE *f = fopen(path, "w");
    if (!f) return SP_ERR_IO;

    fprintf(f, "graph spidermap_topology {\n");
    fprintf(f, "    rankdir=TB;\n");
    fprintf(f, "    node [fontname=\"Helvetica\", fontsize=10];\n");
    fprintf(f, "    edge [fontname=\"Helvetica\", fontsize=8];\n\n");

    for (size_t i = 0; i < g->segment_count; i++) {
        const sp_topo_segment_t *seg = &g->segments[i];
        fprintf(f, "    subgraph cluster_seg_%u {\n", seg->id);
        fprintf(f, "        label=\"%s\";\n", seg->label);
        fprintf(f, "        style=dashed;\n");
        fprintf(f, "        color=\"#CCCCCC\";\n");
        for (size_t j = 0; j < seg->node_count; j++) {
            fprintf(f, "        node_%u;\n", seg->node_ids[j]);
        }
        fprintf(f, "    }\n\n");
    }

    for (size_t i = 0; i < g->node_count; i++) {
        const sp_topo_node_t *node = &g->nodes[i];
        char addr_buf[64];
        sp_topo_addr_str(&node->addr, addr_buf, sizeof(addr_buf));

        const char *label = node->label[0] ? node->label :
                            node->hostname[0] ? node->hostname : addr_buf;

        fprintf(f, "    node_%u [label=\"%s\\n%s\", shape=%s, "
                "style=filled, fillcolor=\"%s\"];\n",
                node->id, label, addr_buf,
                sp_topo_node_shape(node->type),
                sp_topo_node_color(node->type));
    }

    fprintf(f, "\n");

    for (size_t i = 0; i < g->edge_count; i++) {
        const sp_topo_edge_t *edge = &g->edges[i];
        if (!edge->active) continue;

        fprintf(f, "    node_%u -- node_%u [label=\"%s",
                edge->src_node, edge->dst_node,
                sp_topo_edge_type_str(edge->type));

        if (edge->latency_ms > 0.0) {
            fprintf(f, "\\n%.1fms", edge->latency_ms);
        }

        fprintf(f, "\"];\n");
    }

    fprintf(f, "}\n");
    fclose(f);
    return SP_OK;
}

static void sp_topo_json_escape(FILE *f, const char *s) {
    if (!s) { fprintf(f, "null"); return; }
    fputc('"', f);
    for (; *s; s++) {
        switch (*s) {
            case '"':  fprintf(f, "\\\""); break;
            case '\\': fprintf(f, "\\\\"); break;
            case '\n': fprintf(f, "\\n");  break;
            case '\t': fprintf(f, "\\t");  break;
            default:   fputc(*s, f);       break;
        }
    }
    fputc('"', f);
}

sp_err_t sp_topo_export_json(const sp_topo_graph_t *g, const char *path) {
    if (!g || !path) return SP_ERR_INVAL;

    FILE *f = fopen(path, "w");
    if (!f) return SP_ERR_IO;

    fprintf(f, "{\n");
    fprintf(f, "  \"version\": \"1.0\",\n");
    fprintf(f, "  \"generator\": \"spidermap\",\n");

    fprintf(f, "  \"nodes\": [\n");
    for (size_t i = 0; i < g->node_count; i++) {
        const sp_topo_node_t *node = &g->nodes[i];
        char addr_buf[64];
        sp_topo_addr_str(&node->addr, addr_buf, sizeof(addr_buf));

        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": %u,\n", node->id);
        fprintf(f, "      \"type\": ");
        sp_topo_json_escape(f, sp_topo_node_type_str(node->type));
        fprintf(f, ",\n");
        fprintf(f, "      \"addr\": ");
        sp_topo_json_escape(f, addr_buf);
        fprintf(f, ",\n");
        fprintf(f, "      \"hostname\": ");
        sp_topo_json_escape(f, node->hostname[0] ? node->hostname : NULL);
        fprintf(f, ",\n");
        fprintf(f, "      \"label\": ");
        sp_topo_json_escape(f, node->label[0] ? node->label : NULL);
        fprintf(f, ",\n");
        fprintf(f, "      \"color\": ");
        sp_topo_json_escape(f, sp_topo_node_color(node->type));
        fprintf(f, ",\n");
        fprintf(f, "      \"shape\": ");
        sp_topo_json_escape(f, sp_topo_node_shape(node->type));
        fprintf(f, ",\n");
        fprintf(f, "      \"is_gateway\": %s,\n", node->is_gateway ? "true" : "false");
        fprintf(f, "      \"segment_id\": %u,\n", node->segment_id);
        fprintf(f, "      \"distance\": %d\n", node->distance);
        fprintf(f, "    }%s\n", (i < g->node_count - 1) ? "," : "");
    }
    fprintf(f, "  ],\n");

    fprintf(f, "  \"edges\": [\n");
    size_t active_edges = 0;
    for (size_t i = 0; i < g->edge_count; i++) {
        if (!g->edges[i].active) continue;
        active_edges++;
    }

    size_t written = 0;
    for (size_t i = 0; i < g->edge_count; i++) {
        const sp_topo_edge_t *edge = &g->edges[i];
        if (!edge->active) continue;
        written++;

        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": %u,\n", edge->id);
        fprintf(f, "      \"src\": %u,\n", edge->src_node);
        fprintf(f, "      \"dst\": %u,\n", edge->dst_node);
        fprintf(f, "      \"type\": ");
        sp_topo_json_escape(f, sp_topo_edge_type_str(edge->type));
        fprintf(f, ",\n");
        fprintf(f, "      \"weight\": %.4f\n", edge->weight);
        fprintf(f, "    }%s\n", (written < active_edges) ? "," : "");
    }
    fprintf(f, "  ],\n");

    fprintf(f, "  \"segments\": [\n");
    for (size_t i = 0; i < g->segment_count; i++) {
        const sp_topo_segment_t *seg = &g->segments[i];
        char subnet_buf[64];
        struct in_addr sa;
        sa.s_addr = htonl(seg->subnet);
        inet_ntop(AF_INET, &sa, subnet_buf, sizeof(subnet_buf));

        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": %u,\n", seg->id);
        fprintf(f, "      \"subnet\": ");
        sp_topo_json_escape(f, subnet_buf);
        fprintf(f, ",\n");
        fprintf(f, "      \"prefix\": %u,\n", (unsigned)seg->prefix);
        fprintf(f, "      \"label\": ");
        sp_topo_json_escape(f, seg->label[0] ? seg->label : NULL);
        fprintf(f, ",\n");
        fprintf(f, "      \"node_count\": %zu\n", seg->node_count);
        fprintf(f, "    }%s\n", (i < g->segment_count - 1) ? "," : "");
    }
    fprintf(f, "  ]\n");

    fprintf(f, "}\n");
    fclose(f);
    return SP_OK;
}
