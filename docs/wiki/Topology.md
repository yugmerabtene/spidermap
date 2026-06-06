# Network Topology

SpiderMap can automatically map network topology from scan results, identifying hosts, routers, switches, and network segments.

## Table of Contents

- [Overview](#overview)
- [Topology Mapping](#topology-mapping)
- [Node Types](#node-types)
- [Edge Types](#edge-types)
- [Network Segments](#network-segments)
- [Graph Operations](#graph-operations)
- [Export Formats](#export-formats)
- [Topology API](#topology-api)
- [Examples](#examples)

## Overview

The topology subsystem builds a graph representation of the network from scan results:

- **Nodes**: Hosts, routers, switches, firewalls, cloud endpoints
- **Edges**: Connections between nodes (wired, wireless, virtual, tunnel)
- **Segments**: Network subnets grouped by topology

```
┌──────────┐     ┌──────────┐     ┌──────────┐
│  Host A  │─────│  Router  │─────│  Host B  │
│192.168.1.2│    │192.168.1.1│    │192.168.1.3│
└──────────┘     └─────┬────┘     └──────────┘
                       │
                 ┌─────┴────┐
                 │  Switch  │
                 │          │
                 └─────┬────┘
                       │
              ┌────────┼────────┐
              │        │        │
        ┌─────┴──┐ ┌───┴──┐ ┌──┴─────┐
        │ Host C │ │Host D│ │Host E  │
        │.1.10   │ │.1.11 │ │.1.12   │
        └────────┘ └──────┘ └────────┘
```

## Topology Mapping

### Command-Line Usage

```bash
# Enable topology mapping and export to DOT
spidermap -sS -sV -O \
  --topology \
  --topology-export-dot network.dot \
  192.168.1.0/24

# Convert DOT to PNG (requires Graphviz)
dot -Tpng network.dot -o network.png

# Convert DOT to SVG
dot -Tsvg network.dot -o network.svg
```

### Discovery Process

1. **Scan**: Perform a network scan with service and OS detection
2. **Discover**: Build initial graph from scan results
3. **Identify Routers**: Detect gateway devices (multiple subnets, routing capabilities)
4. **Identify Switches**: Detect switching devices (many same-subnet connections)
5. **Map Connections**: Infer edges between nodes
6. **Detect Segments**: Group nodes into network segments by subnet
7. **Export**: Generate DOT or JSON output

### Discovery Functions

| Function | Description |
|----------|-------------|
| `sp_topo_mapper_discover` | Build topology from scan results |
| `sp_topo_identify_routers` | Identify router/gateway nodes |
| `sp_topo_identify_switches` | Identify switch nodes |
| `sp_topo_map_connections` | Infer network connections |
| `sp_topo_detect_segments` | Detect network segments |

### Heuristics

Router identification uses multiple signals:
- Host appears as gateway in routing table
- Host has connections to multiple subnets
- OS fingerprint matches known router OS (Cisco IOS, etc.)
- Host responds to multiple protocol probes

Switch identification:
- Many same-subnet connections through a single MAC
- MAC address vendor matches known switch manufacturers

## Node Types

```c
typedef enum {
    SP_TOPO_NODE_HOST     = 0,  // End host
    SP_TOPO_NODE_ROUTER   = 1,  // Router / gateway
    SP_TOPO_NODE_SWITCH   = 2,  // Network switch
    SP_TOPO_NODE_FIREWALL = 3,  // Firewall
    SP_TOPO_NODE_CLOUD    = 4,  // Cloud / external network
    SP_TOPO_NODE_UNKNOWN  = 5   // Unknown device type
} sp_topo_node_type_t;
```

### Node Structure

```c
typedef struct {
    uint32_t            id;          // Unique node ID
    sp_topo_node_type_t type;        // Node type
    sp_addr_t           addr;        // IP address
    char                hostname[256]; // Resolved hostname
    char                label[64];   // Display label
    uint8_t             mac[6];      // MAC address
    bool                has_mac;     // Whether MAC is known
    uint32_t            ttl;         // Observed TTL
    int                 distance;    // Hop distance
    char                os_name[256]; // Detected OS
    char                vendor[64];  // Device vendor
    bool                is_gateway;  // Whether this is a gateway
    uint32_t            segment_id;  // Network segment ID
} sp_topo_node_t;
```

### Limits

| Parameter | Maximum |
|-----------|---------|
| Nodes | 4096 (`SP_TOPO_MAX_NODES`) |
| Edges | 16384 (`SP_TOPO_MAX_EDGES`) |
| Neighbors per node | 256 (`SP_TOPO_MAX_NEIGHBORS`) |
| Segments | 64 (`SP_TOPO_MAX_SEGMENTS`) |

## Edge Types

```c
typedef enum {
    SP_TOPO_EDGE_WIRED    = 0,  // Ethernet / wired connection
    SP_TOPO_EDGE_WIRELESS = 1,  // Wi-Fi / wireless
    SP_TOPO_EDGE_VIRTUAL  = 2,  // Virtual / overlay network
    SP_TOPO_EDGE_TUNNEL   = 3   // VPN / tunnel
} sp_topo_edge_type_t;
```

### Edge Structure

```c
typedef struct {
    uint32_t            id;          // Unique edge ID
    uint32_t            src_node;    // Source node ID
    uint32_t            dst_node;    // Destination node ID
    sp_topo_edge_type_t type;        // Connection type
    double              weight;      // Edge weight (for pathfinding)
    int                 bandwidth_mbps; // Estimated bandwidth
    double              latency_ms;  // Estimated latency
    bool                active;      // Whether connection is active
} sp_topo_edge_t;
```

## Network Segments

Segments represent logical network groupings (typically subnets):

```c
typedef struct {
    uint32_t  id;              // Segment ID
    uint32_t  subnet;          // Subnet address
    uint8_t   prefix;          // CIDR prefix length
    uint32_t *node_ids;        // Array of node IDs in this segment
    size_t    node_count;      // Number of nodes
    size_t    node_capacity;   // Array capacity
    char      label[64];       // Segment label
} sp_topo_segment_t;
```

## Graph Operations

### Initialization

```c
sp_topo_graph_t graph;
sp_topo_graph_init(&graph);
```

### Adding Nodes and Edges

```c
sp_topo_node_t node = {0};
node.type = SP_TOPO_NODE_HOST;
// ... fill in node fields ...

uint32_t node_id;
sp_topo_add_node(&graph, &node, &node_id);

uint32_t edge_id;
sp_topo_add_edge(&graph, src_id, dst_id, SP_TOPO_EDGE_WIRED, 1.0, &edge_id);
```

### Querying

```c
// Get node by ID
const sp_topo_node_t *node = sp_topo_get_node(&graph, node_id);

// Find node by IP address
uint32_t found_id;
sp_topo_find_node_by_addr(&graph, &addr, &found_id);

// Find node by hostname
sp_topo_find_node_by_hostname(&graph, "router.local", &found_id);

// Get neighbors
uint32_t neighbors[256];
size_t count = 256;
sp_topo_get_neighbors(&graph, node_id, neighbors, &count);

// Count nodes and edges
size_t n = sp_topo_node_count(&graph);
size_t e = sp_topo_edge_count(&graph);
```

### Path Finding

```c
sp_topo_path_t path;
sp_err_t err = sp_topo_shortest_path(&graph, src_id, dst_id, &path);
if (err == SP_OK) {
    printf("Path length: %zu hops, weight: %.2f\n",
           path.length, path.total_weight);
    for (size_t i = 0; i < path.length; i++) {
        const sp_topo_node_t *n = sp_topo_get_node(&graph, path.path[i]);
        printf("  -> %s\n", n->label);
    }
    sp_topo_path_free(&path);
}
```

### Removal

```c
sp_topo_remove_node(&graph, node_id);
sp_topo_remove_edge(&graph, edge_id);
```

### Cleanup

```c
sp_topo_graph_destroy(&graph);
```

## Export Formats

### Graphviz DOT

```bash
spidermap -sS --topology --topology-export-dot network.dot 192.168.1.0/24
```

Example DOT output:

```dot
graph network_topology {
    rankdir=LR;
    node [shape=box];

    node_0 [label="Router\n192.168.1.1", shape=diamond, color=red];
    node_1 [label="Host A\n192.168.1.2", shape=box, color=blue];
    node_2 [label="Host B\n192.168.1.3", shape=box, color=blue];
    node_3 [label="Switch\n", shape=hexagon, color=green];

    node_0 -- node_3 [label="wired"];
    node_3 -- node_1 [label="wired"];
    node_3 -- node_2 [label="wired"];
}
```

Node shapes by type:
- **Host**: box
- **Router**: diamond
- **Switch**: hexagon
- **Firewall**: octagon
- **Cloud**: cloud
- **Unknown**: ellipse

### JSON Export

```c
sp_err_t sp_topo_export_json(const sp_topo_graph_t *g, const char *path);
```

```json
{
  "nodes": [
    {"id": 0, "type": "router", "ip": "192.168.1.1", "hostname": "gateway"},
    {"id": 1, "type": "host", "ip": "192.168.1.2", "hostname": "server1"}
  ],
  "edges": [
    {"id": 0, "src": 0, "dst": 1, "type": "wired", "weight": 1.0}
  ],
  "segments": [
    {"id": 0, "subnet": "192.168.1.0", "prefix": 24, "nodes": [0, 1, 2]}
  ]
}
```

### Rendering with Graphviz

```bash
# PNG output
dot -Tpng network.dot -o network.png

# SVG output (scalable)
dot -Tsvg network.dot -o network.svg

# PDF output
dot -Tpdf network.dot -o network.pdf

# With different layout engines
dot -Kfdp network.dot -Tpng -o network_fdp.png    # Force-directed
neato -Tpng network.dot -o network_neato.png       # Spring model
twopi -Tpng network.dot -o network_twopi.png       # Radial layout
circo -Tpng network.dot -o network_circo.png       # Circular layout
```

## Topology API

### Graph Lifecycle

```c
sp_err_t sp_topo_graph_init(sp_topo_graph_t *g);
void     sp_topo_graph_destroy(sp_topo_graph_t *g);
```

### Node Operations

```c
sp_err_t sp_topo_add_node(sp_topo_graph_t *g, const sp_topo_node_t *node, uint32_t *id);
sp_err_t sp_topo_remove_node(sp_topo_graph_t *g, uint32_t id);
const sp_topo_node_t *sp_topo_get_node(const sp_topo_graph_t *g, uint32_t id);
size_t sp_topo_node_count(const sp_topo_graph_t *g);
```

### Edge Operations

```c
sp_err_t sp_topo_add_edge(sp_topo_graph_t *g, uint32_t src, uint32_t dst,
                           sp_topo_edge_type_t type, double weight, uint32_t *id);
sp_err_t sp_topo_remove_edge(sp_topo_graph_t *g, uint32_t id);
const sp_topo_edge_t *sp_topo_get_edge(const sp_topo_graph_t *g, uint32_t id);
size_t sp_topo_edge_count(const sp_topo_graph_t *g);
```

### Search

```c
sp_err_t sp_topo_find_node_by_addr(const sp_topo_graph_t *g, const sp_addr_t *addr, uint32_t *id);
sp_err_t sp_topo_find_node_by_hostname(const sp_topo_graph_t *g, const char *hostname, uint32_t *id);
sp_err_t sp_topo_get_neighbors(const sp_topo_graph_t *g, uint32_t node_id,
                                uint32_t *neighbors, size_t *count);
sp_err_t sp_topo_shortest_path(const sp_topo_graph_t *g, uint32_t src, uint32_t dst,
                                sp_topo_path_t *path);
void     sp_topo_path_free(sp_topo_path_t *path);
```

### Discovery and Export

```c
sp_err_t sp_topo_mapper_discover(sp_topo_graph_t *g, const sp_scan_result_t *results);
sp_err_t sp_topo_identify_routers(sp_topo_graph_t *g, const sp_scan_result_t *results);
sp_err_t sp_topo_identify_switches(sp_topo_graph_t *g, const sp_scan_result_t *results);
sp_err_t sp_topo_map_connections(sp_topo_graph_t *g);
sp_err_t sp_topo_detect_segments(sp_topo_graph_t *g);
sp_err_t sp_topo_export_dot(const sp_topo_graph_t *g, const char *path);
sp_err_t sp_topo_export_json(const sp_topo_graph_t *g, const char *path);
```

### Utility

```c
const char *sp_topo_node_type_str(sp_topo_node_type_t t);
const char *sp_topo_edge_type_str(sp_topo_edge_type_t t);
```

## Examples

### Full Topology Scan

```bash
# Comprehensive scan with topology mapping
spidermap -sS -sV -O -T4 \
  --topology \
  --topology-export-dot full_network.dot \
  -oJ scan_results.json \
  192.168.1.0/24 10.0.0.0/24

# Generate visualization
dot -Tpng full_network.dot -o full_network.png
```

### Library Usage

```c
#include <spidermap/core.h>
#include <spidermap/topology.h>

int main(void) {
    sp_ctx_t *ctx = sp_create();
    sp_config_t *cfg = (sp_config_t *)sp_get_config(ctx);
    cfg->scan_type = SP_SCAN_SYN;
    cfg->service_detect = true;
    cfg->os_detect = true;
    cfg->topology_map = true;

    sp_add_target(ctx, "192.168.1.0/24");
    sp_add_port(ctx, "22,80,443");

    sp_err_t err = sp_scan_run(ctx);
    if (err != SP_OK) {
        sp_destroy(ctx);
        return 1;
    }

    const sp_scan_result_t *results = sp_get_results(ctx);

    sp_topo_graph_t graph;
    sp_topo_graph_init(&graph);

    sp_topo_mapper_discover(&graph, results);
    sp_topo_identify_routers(&graph, results);
    sp_topo_identify_switches(&graph, results);
    sp_topo_map_connections(&graph);
    sp_topo_detect_segments(&graph);

    sp_topo_export_dot(&graph, "network.dot");

    printf("Topology: %zu nodes, %zu edges, %zu segments\n",
           sp_topo_node_count(&graph),
           sp_topo_edge_count(&graph),
           graph.segment_count);

    sp_topo_graph_destroy(&graph);
    sp_destroy(ctx);
    return 0;
}
```

## See Also

- [Usage](Usage.md) - Topology command-line options
- [Output Formats](OutputFormats.md) - Scan result formats
- [API Reference](API.md) - Core library API
