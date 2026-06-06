# API Reference

Complete C library API reference for embedding SpiderMap into applications.

## Table of Contents

- [Headers](#headers)
- [Lifecycle](#lifecycle)
- [Configuration](#configuration)
- [Target Management](#target-management)
- [Port Management](#port-management)
- [Callbacks](#callbacks)
- [Scan Execution](#scan-execution)
- [Results](#results)
- [Push Control](#push-control)
- [Plugin Management](#plugin-management)
- [Error Handling](#error-handling)
- [Utility Functions](#utility-functions)
- [Type Reference](#type-reference)
- [Complete Example](#complete-example)

## Headers

Include the main header for full API access:

```c
#include <spidermap/core.h>
#include <spidermap/config.h>
#include <spidermap/types.h>
```

Individual module headers are available for fine-grained inclusion:

```c
#include <spidermap/scanner.h>
#include <spidermap/engine.h>
#include <spidermap/output.h>
#include <spidermap/push.h>
#include <spidermap/plugin.h>
#include <spidermap/topology.h>
#include <spidermap/timing.h>
#include <spidermap/target.h>
#include <spidermap/packet.h>
#include <spidermap/log.h>
```

## Lifecycle

### sp_create

```c
sp_ctx_t *sp_create(void);
```

Creates a new SpiderMap context with default configuration. The context holds all state for a scan session.

**Returns**: Pointer to new context, or `NULL` on failure.

### sp_destroy

```c
void sp_destroy(sp_ctx_t *ctx);
```

Destroys a SpiderMap context and frees all associated resources. Any running scan is stopped before destruction.

**Parameters**:
- `ctx` - Context to destroy

### sp_init

```c
sp_err_t sp_init(sp_ctx_t *ctx);
```

Initializes the context (called internally by `sp_create`). Sets up logging, raw sockets, and internal data structures.

**Returns**: `SP_OK` on success, or an error code.

### sp_version

```c
const char *sp_version(void);
```

Returns the SpiderMap version string (e.g., `"1.0.0"`).

## Configuration

### sp_config_default

```c
sp_err_t sp_config_default(sp_config_t *cfg);
```

Fills a configuration structure with default values.

### sp_config_parse

```c
sp_err_t sp_config_parse(sp_config_t *cfg, int argc, char **argv);
```

Parses command-line arguments into a configuration structure.

### sp_config_validate

```c
sp_err_t sp_config_validate(const sp_config_t *cfg);
```

Validates a configuration, checking for conflicting options and invalid values.

### sp_config_load_file

```c
sp_err_t sp_config_load_file(sp_config_t *cfg, const char *path);
```

Loads configuration from a file.

### sp_get_config

```c
const sp_config_t *sp_get_config(const sp_ctx_t *ctx);
```

Returns a read-only pointer to the context's configuration.

### Configuration Structure

```c
typedef struct {
    sp_scan_type_t    scan_type;        // Scan type (SP_SCAN_SYN, etc.)
    sp_scan_mode_t    scan_mode;        // Mode (FAST, DEEP, ADAPT)
    sp_timing_level_t timing;           // Timing template (T0-T5)
    uint32_t          rate_limit;       // Rate limit (packets/sec)
    uint32_t          min_rate;         // Minimum rate
    uint32_t          max_rate;         // Maximum rate
    uint32_t          max_retries;      // Max retransmissions
    uint32_t          host_timeout_ms;  // Per-host timeout
    uint32_t          scan_delay_ms;    // Delay between probes
    uint32_t          min_parallelism;  // Min probe parallelism
    uint32_t          max_parallelism;  // Max probe parallelism
    uint16_t         *ports;            // Port array
    size_t            port_count;       // Number of ports
    bool              service_detect;   // Enable service detection
    bool              os_detect;        // Enable OS detection
    bool              tls_analyze;      // Enable TLS analysis
    bool              vuln_check;       // Enable vulnerability checks
    // ... (see config.h for full structure)
} sp_config_t;
```

## Target Management

### sp_add_target

```c
sp_err_t sp_add_target(sp_ctx_t *ctx, const char *target);
```

Adds a target to the scan. Accepts IP addresses, CIDR ranges, hostnames, and ranges.

**Parameters**:
- `ctx` - SpiderMap context
- `target` - Target string (e.g., `"192.168.1.1"`, `"10.0.0.0/24"`, `"host.example.com"`)

### sp_add_target_range

```c
sp_err_t sp_add_target_range(sp_ctx_t *ctx, const char *cidr);
```

Adds a CIDR range target.

### sp_add_target_file

```c
sp_err_t sp_add_target_file(sp_ctx_t *ctx, const char *path);
```

Reads targets from a file (one per line).

### sp_exclude_target

```c
sp_err_t sp_exclude_target(sp_ctx_t *ctx, const char *target);
```

Excludes a target from the scan.

## Port Management

### sp_add_port

```c
sp_err_t sp_add_port(sp_ctx_t *ctx, const char *portspec);
```

Adds ports to scan. Supports individual ports, ranges, and comma-separated lists.

**Examples**:
```c
sp_add_port(ctx, "22,80,443");
sp_add_port(ctx, "1-1024");
sp_add_port(ctx, "22,80,8000-9000");
```

## Callbacks

SpiderMap provides four callback types for receiving scan events.

### sp_set_callback_port

```c
sp_err_t sp_set_callback_port(sp_ctx_t *ctx, sp_port_callback_t cb, void *ud);
```

Called for each port result as it is discovered.

```c
typedef void (*sp_port_callback_t)(
    const sp_port_result_t *port,
    const sp_addr_t *host,
    void *userdata
);
```

### sp_set_callback_result

```c
sp_err_t sp_set_callback_result(sp_ctx_t *ctx, sp_result_callback_t cb, void *ud);
```

Called when a complete host result is available.

```c
typedef void (*sp_result_callback_t)(
    const sp_host_result_t *host,
    void *userdata
);
```

### sp_set_callback_progress

```c
sp_err_t sp_set_callback_progress(sp_ctx_t *ctx, sp_progress_callback_t cb, void *ud);
```

Called periodically with scan progress.

```c
typedef void (*sp_progress_callback_t)(
    double progress,      // 0.0 to 1.0
    uint64_t scanned,     // Targets scanned so far
    uint64_t total,       // Total targets
    void *userdata
);
```

### sp_set_callback_log

```c
sp_err_t sp_set_callback_log(sp_ctx_t *ctx, sp_log_callback_t cb, void *ud);
```

Called for log messages.

```c
typedef void (*sp_log_callback_t)(
    int level,           // Log level (0=error, 1=warn, 2=info, 3=debug, 4=trace)
    const char *msg,
    void *userdata
);
```

## Scan Execution

### sp_scan_run

```c
sp_err_t sp_scan_run(sp_ctx_t *ctx);
```

Runs a complete scan synchronously. Blocks until the scan is finished.

**Returns**: `SP_OK` on success, or an error code.

### sp_scan_start

```c
sp_err_t sp_scan_start(sp_ctx_t *ctx);
```

Starts a scan asynchronously. Returns immediately; the scan runs in background threads.

### sp_scan_wait

```c
sp_err_t sp_scan_wait(sp_ctx_t *ctx);
```

Waits for an asynchronous scan to complete.

### sp_scan_stop

```c
sp_err_t sp_scan_stop(sp_ctx_t *ctx);
```

Stops a running scan.

### sp_scan_running

```c
bool sp_scan_running(const sp_ctx_t *ctx);
```

Returns `true` if a scan is currently running.

### sp_scan_progress

```c
double sp_scan_progress(const sp_ctx_t *ctx);
```

Returns scan progress as a value between 0.0 and 1.0.

## Results

### sp_get_results

```c
const sp_scan_result_t *sp_get_results(const sp_ctx_t *ctx);
```

Returns a pointer to the complete scan results. Only valid after scan completion.

### Statistics Functions

```c
uint64_t sp_packets_sent(const sp_ctx_t *ctx);
uint64_t sp_packets_received(const sp_ctx_t *ctx);
uint64_t sp_hosts_scanned(const sp_ctx_t *ctx);
uint64_t sp_hosts_up(const sp_ctx_t *ctx);
uint64_t sp_ports_open(const sp_ctx_t *ctx);
double   sp_pps(const sp_ctx_t *ctx);
```

### sp_free_results

```c
void sp_free_results(sp_scan_result_t *result);
```

Frees a scan result structure.

### Result Structures

```c
typedef struct {
    sp_addr_t       addr;           // Host address
    char            hostname[256];  // Resolved hostname
    sp_host_state_t state;          // Host state (up/down)
    bool            is_up;          // Quick check for host up
    uint8_t         mac[6];         // MAC address (if available)
    bool            has_mac;        // Whether MAC was captured
    char            os_name[256];   // Detected OS name
    char            os_vendor[256]; // OS vendor
    float           os_accuracy;    // OS detection accuracy (0.0-1.0)
    int             distance;       // Network hop count
    sp_port_result_t *ports;        // Array of port results
    size_t          port_count;     // Number of ports
    int64_t         scan_time_us;   // Time to scan this host (microseconds)
} sp_host_result_t;

typedef struct {
    uint16_t       port;            // Port number
    sp_proto_t     proto;           // Protocol (tcp/udp/sctp)
    sp_port_state_t state;          // Port state
    char           service[128];    // Service name (e.g., "ssh")
    char           product[128];    // Product name (e.g., "OpenSSH")
    char           version[128];    // Version string (e.g., "8.2p1")
    char           extra[8192];     // Extra information
    char           banner[8192];    // Raw banner text
    float          confidence;      // Detection confidence (0.0-1.0)
    int            reason;          // Reason code for state
    uint32_t       ttl;             // TTL from response
} sp_port_result_t;

typedef struct {
    sp_host_result_t *hosts;        // Array of host results
    size_t           host_count;    // Number of hosts
    int64_t          start_time;    // Scan start timestamp
    int64_t          end_time;      // Scan end timestamp
    uint64_t         packets_sent;  // Total packets sent
    uint64_t         packets_received; // Total packets received
    uint64_t         bytes_sent;    // Total bytes sent
    uint64_t         bytes_received;   // Total bytes received
    double           avg_pps;       // Average packets per second
    sp_scan_type_t   scan_type;     // Scan type used
    sp_scan_mode_t   scan_mode;     // Scan mode used
    char             scanner_version[32];
    char             command_line[4096];
} sp_scan_result_t;
```

## Push Control

### sp_push_start

```c
sp_err_t sp_push_start(sp_ctx_t *ctx);
```

Starts configured push mechanisms (WebSocket, HTTP, TCP, webhooks).

### sp_push_stop

```c
sp_err_t sp_push_stop(sp_ctx_t *ctx);
```

Stops all active push mechanisms.

## Plugin Management

### sp_plugin_load

```c
sp_err_t sp_plugin_load(sp_ctx_t *ctx, const char *name);
```

Loads a plugin by name.

### sp_plugin_unload

```c
sp_err_t sp_plugin_unload(sp_ctx_t *ctx, const char *name);
```

Unloads a plugin by name.

### sp_plugin_list

```c
sp_err_t sp_plugin_list(sp_ctx_t *ctx, const char **names, size_t *count);
```

Lists all loaded plugins.

## Error Handling

All functions return `sp_err_t`:

```c
typedef enum {
    SP_OK           =  0,   // Success
    SP_ERR_NOMEM    = -1,   // Out of memory
    SP_ERR_INVAL    = -2,   // Invalid argument
    SP_ERR_IO       = -3,   // I/O error
    SP_ERR_NET      = -4,   // Network error
    SP_ERR_TIMEOUT  = -5,   // Timeout
    SP_ERR_PERM     = -6,   // Permission denied
    SP_ERR_BUSY     = -7,   // Resource busy
    SP_ERR_NOTFOUND = -8,   // Not found
    SP_ERR_EXISTS   = -9,   // Already exists
    SP_ERR_OVERFLOW = -10,  // Buffer overflow
    SP_ERR_PLUGIN   = -11,  // Plugin error
    SP_ERR_CONFIG   = -12,  // Configuration error
    SP_ERR_TARGET   = -13,  // Target error
    SP_ERR_SCAN     = -14,  // Scan error
    SP_ERR_PUSH     = -15,  // Push error
    SP_ERR_CRYPTO   = -16,  // Crypto error
    SP_ERR_DNS      = -17,  // DNS error
    SP_ERR_SOCKET   = -18,  // Socket error
    SP_ERR_BIND     = -19,  // Bind error
    SP_ERR_CONNECT  = -20,  // Connect error
    SP_ERR_EOF      = -21,  // End of file
    SP_ERR_AGAIN    = -22,  // Try again
    SP_ERR_UNKNOWN  = -99   // Unknown error
} sp_err_t;
```

### sp_err_str

```c
const char *sp_err_str(sp_err_t e);
```

Returns a human-readable string for an error code.

## Utility Functions

### Inline String Converters

```c
const char *sp_port_state_str(sp_port_state_t s);
const char *sp_host_state_str(sp_host_state_t s);
const char *sp_scan_type_str(sp_scan_type_t t);
const char *sp_proto_str(sp_proto_t p);
```

## Type Reference

### Scan Types

```c
typedef enum {
    SP_SCAN_SYN,           // TCP SYN
    SP_SCAN_CONNECT,       // TCP Connect
    SP_SCAN_ACK,           // TCP ACK
    SP_SCAN_WINDOW,        // TCP Window
    SP_SCAN_FIN,           // TCP FIN
    SP_SCAN_NULL,          // TCP NULL
    SP_SCAN_XMAS,          // TCP XMAS
    SP_SCAN_UDP,           // UDP
    SP_SCAN_SCTP_INIT,     // SCTP INIT
    SP_SCAN_SCTP_COOKIE,   // SCTP COOKIE-ECHO
    SP_SCAN_ICMP_ECHO,     // ICMP Echo
    SP_SCAN_ICMP_TIMESTAMP,// ICMP Timestamp
    SP_SCAN_ICMP_NETMASK,  // ICMP Netmask
    SP_SCAN_ARP,           // ARP
    SP_SCAN_IDLE,          // Idle/Zombie
    SP_SCAN_IP_PROTO,      // IP Protocol
    SP_SCAN_MAIMON         // Maimon (FIN+ACK)
} sp_scan_type_t;
```

### Timing Levels

```c
typedef enum {
    SP_TIMING_PARANOID   = 0,  // T0
    SP_TIMING_SNEAKY     = 1,  // T1
    SP_TIMING_POLITE     = 2,  // T2
    SP_TIMING_NORMAL     = 3,  // T3 (default)
    SP_TIMING_AGGRESSIVE = 4,  // T4
    SP_TIMING_INSANE     = 5   // T5
} sp_timing_level_t;
```

### Port States

```c
typedef enum {
    SP_PORT_UNKNOWN        = 0,
    SP_PORT_OPEN           = 1,
    SP_PORT_CLOSED         = 2,
    SP_PORT_FILTERED       = 3,
    SP_PORT_UNFILTERED     = 4,
    SP_PORT_OPEN_FILTERED  = 5,
    SP_PORT_CLOSED_FILTERED= 6,
    SP_PORT_TESTING        = 7
} sp_port_state_t;
```

## Complete Example

```c
#include <spidermap/core.h>
#include <spidermap/config.h>
#include <stdio.h>
#include <arpa/inet.h>

static void on_port(const sp_port_result_t *port, const sp_addr_t *host, void *ud) {
    char ip_buf[INET_ADDRSTRLEN];
    const struct sockaddr_in *sin = &host->sa.v4;
    inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf));

    printf("%s:%d/%s  %s  %s %s\n",
           ip_buf,
           port->port,
           sp_proto_str(port->proto),
           sp_port_state_str(port->state),
           port->service,
           port->product);
}

static void on_progress(double progress, uint64_t scanned, uint64_t total, void *ud) {
    printf("\rProgress: %.1f%% (%lu/%lu)", progress * 100.0, scanned, total);
    fflush(stdout);
}

int main(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) {
        fprintf(stderr, "Failed to create context\n");
        return 1;
    }

    sp_config_t *cfg = (sp_config_t *)sp_get_config(ctx);
    cfg->scan_type = SP_SCAN_SYN;
    cfg->timing = SP_TIMING_AGGRESSIVE;
    cfg->service_detect = true;

    sp_add_target(ctx, "192.168.1.0/24");
    sp_add_port(ctx, "22,80,443,8080");

    sp_set_callback_port(ctx, on_port, NULL);
    sp_set_callback_progress(ctx, on_progress, NULL);

    sp_err_t err = sp_scan_run(ctx);
    if (err != SP_OK) {
        fprintf(stderr, "Scan failed: %s\n", sp_err_str(err));
    }

    const sp_scan_result_t *results = sp_get_results(ctx);
    if (results) {
        printf("\n\nScan complete: %lu hosts up, %lu packets sent\n",
               sp_hosts_up(ctx), sp_packets_sent(ctx));
    }

    sp_destroy(ctx);
    return 0;
}
```

### Compilation

```bash
gcc -o myscanner myscanner.c -lspidermap -lpthread -ldl
```

## See Also

- [Plugin Development](Plugins.md) - Plugin API and lifecycle
- [Architecture](Architecture.md) - Internal design details
- [Examples](Examples.md) - More usage examples
