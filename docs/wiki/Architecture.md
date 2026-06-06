# Architecture

SpiderMap is built on a high-performance, multi-threaded architecture designed for maximum packet throughput with minimal resource usage.

## Table of Contents

- [Overview](#overview)
- [Threading Model](#threading-model)
- [Ring Buffers](#ring-buffers)
- [Cryptographic Permutation](#cryptographic-permutation)
- [Congestion Control](#congestion-control)
- [RTT Estimation](#rtt-estimation)
- [Rate Limiting](#rate-limiting)
- [Packet Pipeline](#packet-pipeline)
- [Memory Management](#memory-management)
- [Plugin Architecture](#plugin-architecture)
- [Module Overview](#module-overview)

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                         Main Thread                              │
│    (Configuration, Target Parsing, Result Aggregation)          │
└────────────────────────┬────────────────────────────────────────┘
                         │
            ┌────────────┼────────────┐
            │            │            │
            ▼            ▼            ▼
     ┌────────────┐ ┌────────────┐ ┌────────────┐
     │   Sender   │ │  Receiver  │ │  Analyzer  │
     │   Thread   │ │   Thread   │ │   Thread   │
     └──────┬─────┘ └──────┬─────┘ └──────┬─────┘
            │              │              │
            └──────────────┴──────────────┘
                           │
                   ┌───────▼───────┐
                   │  Ring Buffer  │
                   │  (Lock-Free)  │
                   └───────────────┘
```

The scanner decomposes network scanning into three concurrent stages connected by lock-free ring buffers:

1. **Sender Thread** - Forges and transmits probe packets at a controlled rate
2. **Receiver Thread** - Captures and classifies response packets
3. **Analyzer Thread** - Correlates responses with probes, detects services and OS fingerprints

## Threading Model

SpiderMap uses POSIX threads (`pthreads`) with atomic operations for coordination.

### Engine Structure

The engine (`sp_engine_t`) manages three worker threads:

```c
typedef struct {
    pthread_t       sender_thread;
    pthread_t       receiver_thread;
    pthread_t       analyzer_thread;
    atomic_bool     sender_running;
    atomic_bool     receiver_running;
    atomic_bool     analyzer_running;
    atomic_bool     sender_done;
    atomic_bool     receiver_done;
    atomic_bool     analyzer_done;
    atomic_bool     shutdown_requested;
    void           *send_ring;
    void           *recv_ring;
    sp_ctx_t       *ctx;
    uint64_t        send_count;
    uint64_t        recv_count;
    uint64_t        analyze_count;
    pthread_mutex_t stats_mutex;
} sp_engine_t;
```

### Thread Lifecycle

1. **Initialization**: Main thread parses configuration, builds target set, initializes ring buffers
2. **Start**: All three worker threads are launched simultaneously
3. **Running**: Threads operate independently, communicating only through ring buffers
4. **Shutdown**: Sender finishes first, then receiver drains remaining packets, then analyzer processes final results
5. **Aggregation**: Main thread collects and merges results from all workers

### Maximum Concurrency

The engine supports up to 64 worker threads (`SP_ENGINE_MAX_WORKERS`), though the default configuration uses 3 dedicated threads (sender, receiver, analyzer).

## Ring Buffers

SpiderMap uses lock-free single-producer single-consumer (SPSC) ring buffers for inter-thread communication.

### Design

```c
typedef struct {
    void         **items;
    size_t         capacity;
    size_t         mask;
    atomic_size_t  head;
    atomic_size_t  tail;
} sp_ring_buffer_t;
```

Key properties:

- **Power-of-two capacity**: The capacity is always a power of 2, enabling fast modulo via bitmask (`mask = capacity - 1`)
- **Lock-free**: Uses `atomic_size_t` for head and tail pointers with acquire/release semantics
- **Default size**: 65536 entries (`SP_RING_BUFFER_SIZE = 1 << 16`)
- **Zero-copy**: Stores pointers to packet data, not copies

### Operations

| Operation | Description | Complexity |
|-----------|-------------|------------|
| `sp_ring_push` | Enqueue an item (producer) | O(1) |
| `sp_ring_pop` | Dequeue an item (consumer) | O(1) |
| `sp_ring_empty` | Check if buffer is empty | O(1) |
| `sp_ring_size` | Get current item count | O(1) |

### Data Flow

```
Sender Thread ──[send_ring]──> Network
                                   │
Network ──[raw_socket]──> Receiver Thread ──[recv_ring]──> Analyzer Thread
```

- **Send Ring**: Analyzer produces probe descriptors, sender consumes and transmits them
- **Recv Ring**: Receiver produces captured packets, analyzer consumes and processes them

## Cryptographic Permutation

SpiderMap uses an AES-128-based Format-Preserving Encryption (FPE) permutation to randomize scan order.

### Purpose

- **Unpredictability**: Scan order appears random to external observers, preventing pattern-based detection
- **Determinism**: Given the same seed, the permutation is reproducible
- **Completeness**: Every target is visited exactly once (bijection)
- **Shardability**: Supports distributed scanning across multiple machines

### Implementation

```c
typedef struct {
    uint32_t key[SP_PERM_KEY_WORDS];   // 128-bit key (4 x 32-bit words)
    uint64_t range;                     // Total scan space size
    uint64_t block_bits;                // Block size in bits
    uint64_t block_range;              // Range of the Feistel block
    uint32_t half_bits;                 // Half-block size
    uint32_t half_mask;                 // Half-block bitmask
    uint64_t index;                     // Current position
    uint64_t total;                     // Total elements
    uint32_t shard_index;               // Distributed scan shard ID
    uint32_t shard_total;               // Total number of shards
} sp_permutation_t;
```

The permutation uses a 4-round Feistel network:

1. Split the index into left and right halves
2. Apply 4 rounds of: `L_new = R_old; R_new = L_old XOR F(R_old, key_round)`
3. The round function `F` uses multiplication and XOR for mixing
4. Concatenate the final halves to get the permuted index

### Sharding

For distributed scanning, the permutation supports sharding:

```c
sp_err_t sp_perm_init_shard(sp_permutation_t *perm, uint64_t total,
                            uint32_t seed, uint32_t shard_idx,
                            uint32_t shard_count);
```

Each shard scans a disjoint subset of the target space. Given `N` shards, shard `i` processes indices `i, i+N, i+2N, ...` through the permutation.

### Resume Capability

Scan progress can be saved and restored:

```c
sp_err_t sp_perm_save(const sp_permutation_t *perm, const char *path);
sp_err_t sp_perm_restore(sp_permutation_t *perm, const char *path);
```

This enables resuming interrupted scans from the exact point of interruption.

## Congestion Control

SpiderMap implements TCP-inspired congestion control for adaptive scan rate adjustment.

### Phases

```c
typedef enum {
    SP_CONGESTION_SLOW_START = 0,
    SP_CONGESTION_AVOIDANCE = 1,
    SP_CONGESTION_RECOVERY = 2
} sp_congestion_phase_t;
```

### Slow Start

- Initial phase where the congestion window (`cwnd`) doubles each RTT
- Grows exponentially: `cwnd = cwnd + 1` per ACK received
- Continues until `cwnd >= ssthresh` (slow start threshold)

### Congestion Avoidance

- Linear growth phase: `cwnd = cwnd + 1/cwnd` per ACK
- Provides stable, gradual increase in scan rate
- Entered when `cwnd >= ssthresh`

### Loss Recovery

When packet loss is detected (no response within timeout):

- `ssthresh = cwnd / 2`
- `cwnd = ssthresh`
- Phase resets to slow start

```c
typedef struct {
    sp_congestion_phase_t phase;
    double  cwnd;          // Current congestion window
    double  ssthresh;      // Slow start threshold
    double  min_cwnd;      // Minimum window size
    double  max_cwnd;      // Maximum window size
    uint32_t dup_acks;     // Duplicate ACK counter
    uint64_t total_acks;   // Total ACKs received
    uint64_t total_losses; // Total losses detected
} sp_congestion_t;
```

## RTT Estimation

SpiderMap uses the Jacobson/Karels algorithm for Round-Trip Time estimation, the same algorithm used by TCP.

### Algorithm

```c
typedef struct {
    double srtt;          // Smoothed RTT
    double rttvar;        // RTT variance
    double rto;           // Retransmission timeout
    double min_rtt;       // Minimum observed RTT
    double max_rtt;       // Maximum observed RTT
    double initial_rtt;   // Initial RTT estimate
    uint32_t sample_count;
} sp_rtt_t;
```

Constants:
- `SP_RTT_ALPHA = 8` (smoothing factor for SRTT)
- `SP_RTT_BETA = 4` (smoothing factor for RTTVAR)

Update formulas:
```
RTTVAR = (1 - BETA) * RTTVAR + BETA * |SRTT - sample|
SRTT   = (1 - ALPHA) * SRTT + ALPHA * sample
RTO    = SRTT + max(G, 4 * RTTVAR)
```

Where `G` is the clock granularity.

### Timeout Calculation

The retransmission timeout (`RTO`) is bounded by `min_rtt` and `max_rtt` configuration values, preventing excessively short or long timeouts.

## Rate Limiting

The rate limiter uses a token bucket algorithm to enforce packet rate limits.

```c
typedef struct {
    uint32_t min_rate;              // Minimum packets per second
    uint32_t max_rate;              // Maximum packets per second
    atomic_uint_least32_t current_rate;
    uint32_t initial_rate;
    int64_t  last_adjust_us;
    uint32_t adjust_interval_us;
    uint64_t tokens;                // Available tokens
    uint64_t max_tokens;            // Bucket capacity
    int64_t  last_token_us;         // Last refill timestamp
} sp_rate_limit_t;
```

### Token Bucket

- Tokens accumulate at `current_rate` per second
- Each packet consumes one token
- If no tokens available, the sender blocks
- Bucket capacity is `max_tokens`, preventing burst accumulation

### Adaptive Rate

The rate adjusts based on congestion control feedback:

```c
void sp_timing_adapt(sp_timing_t *t, int64_t now_us);
```

- On ACK: increase rate (congestion window grows)
- On loss: decrease rate (congestion window shrinks)
- Rate is bounded by `min_rate` and `max_rate`

## Packet Pipeline

### Packet Construction

SpiderMap builds packets from scratch using raw sockets:

```
IP Header → TCP/UDP/ICMP/SCTP Header → Payload → Checksum
```

Supported packet types:

| Protocol | Header Size | Build Function |
|----------|-------------|----------------|
| TCP | 20 bytes | `sp_build_tcp_packet` |
| UDP | 8 bytes | `sp_build_udp_packet` |
| ICMP | 8 bytes | `sp_build_icmp_packet` |
| SCTP | 12 bytes | `sp_build_sctp_header` |
| ARP | Variable | `sp_build_arp` |

### Probe Tracking

In-flight probes are tracked in a probe table:

```c
typedef struct {
    uint32_t dst_ip;
    uint16_t dst_port;
    uint16_t src_port;
    uint32_t seq;
    int64_t  send_time_us;
    int64_t  timeout_us;
    uint8_t  retransmits;
    uint8_t  flags;
    bool     active;
} sp_probe_t;
```

The probe table (`sp_probe_table_t`) holds up to 8192 in-flight probes (`SP_INFLIGHT_MAX`), correlating sent probes with received responses using sequence numbers and source ports.

### Packet Capture

The capture subsystem supports batched reception:

```c
typedef struct {
    sp_raw_socket_t     *socket;
    sp_capture_filter_t  filter;
    int                  timeout_ms;
    sp_captured_packet_t packets[SP_CAPTURE_MAX_BATCH]; // 256 packets
    size_t               count;
    bool                 running;
} sp_capture_t;
```

## Memory Management

### Memory Pool

SpiderMap uses a slab allocator for high-frequency allocations:

```c
typedef struct {
    size_t obj_size;
    size_t block_size;
    size_t objs_per_block;
    sp_pool_block_t *blocks;
    sp_pool_free_node_t *free_list;
    size_t total_alloc;
    size_t total_free;
    pthread_mutex_t lock;
} sp_pool_t;
```

- Allocates objects in fixed-size blocks (default 4096 bytes)
- Free objects are tracked in a free list for O(1) recycling
- Thread-safe with mutex protection

### Bloom Filter

Used for fast duplicate detection:

```c
typedef struct {
    uint8_t *bits;
    size_t   bit_count;
    size_t   byte_count;
    uint32_t num_hashes;
    size_t   count;
} sp_bloom_filter_t;
```

### Hash Table

General-purpose hash table with chaining:

```c
typedef struct {
    sp_hash_entry_t **buckets;
    size_t capacity;
    size_t count;
    uint32_t seed;
} sp_hash_table_t;
```

Hash functions available: FNV-1a, MurmurHash3, string hash, integer hash.

## Plugin Architecture

Plugins are loaded dynamically via `dlopen()` and managed through a registry:

```
┌──────────────────────────────────────────┐
│            Plugin Registry                │
│  ┌────────┐ ┌────────┐ ┌────────┐       │
│  │Plugin A│ │Plugin B│ │Plugin C│  ...   │
│  └────┬───┘ └────┬───┘ └────┬───┘       │
│       │          │          │             │
│  ┌────▼──────────▼──────────▼────┐       │
│  │        Plugin API              │       │
│  │  (log, get_hosts, send_raw)   │       │
│  └───────────────────────────────┘       │
└──────────────────────────────────────────┘
```

Each plugin is a shared object (`.so`) exporting `spidermap_plugin_init()`.

See [Plugins](Plugins.md) for detailed plugin development documentation.

## Module Overview

### Source Layout

```
src/
├── core/           Core engine, config, scanner, target management
├── net/            Raw sockets, packet construction, capture, ARP, DNS, TCP stack
├── scan/           Scan type implementations (SYN, Connect, ACK, UDP, etc.)
├── analysis/       Service detection, banner grabbing, OS fingerprinting, TLS, vuln checks
├── timing/         Congestion control, RTT estimation, rate limiting
├── output/         Output formatters (JSON, XML, CSV, text, NDJSON)
├── push/           Real-time push (WebSocket, HTTP, TCP, webhooks)
├── topology/       Network topology mapping, graph, visualization
├── plugin/         Plugin loader, registry, API
└── util/           Pool allocator, ring buffer, hash, logging, string utilities
```

### Header Organization

```
include/
├── spidermap/      Public API headers
│   ├── core.h      Main entry point
│   ├── config.h    Configuration and context management
│   ├── types.h     All type definitions, enums, constants
│   ├── scanner.h   Scanner lifecycle
│   ├── engine.h    Threading engine
│   ├── plugin.h    Plugin API
│   ├── output.h    Output writers
│   ├── push.h      Push mechanisms
│   ├── topology.h  Topology mapping
│   ├── timing.h    Timing and congestion control
│   ├── target.h    Target set management
│   ├── packet.h    Packet construction/parsing
│   └── ...         Other module headers
└── internal/
    └── spidermap_internal.h  Private structures
```

## See Also

- [Performance](Performance.md) - Performance tuning and benchmarks
- [API Reference](API.md) - Complete C library API
- [Plugins](Plugins.md) - Plugin development guide
