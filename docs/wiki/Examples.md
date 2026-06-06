# Examples

Practical examples for common scanning scenarios using SpiderMap.

## Table of Contents

- [Basic Scanning](#basic-scanning)
- [Comprehensive Network Audit](#comprehensive-network-audit)
- [Stealth Scan with IDS Evasion](#stealth-scan-with-ids-evasion)
- [Vulnerability Assessment](#vulnerability-assessment)
- [Real-Time Monitoring Dashboard](#real-time-monitoring-dashboard)
- [Network Topology Mapping](#network-topology-mapping)
- [Large-Scale Scanning](#large-scale-scanning)
- [UDP Service Discovery](#udp-service-discovery)
- [Firewall Rule Mapping](#firewall-rule-mapping)
- [OS Detection Survey](#os-detection-survey)
- [TLS/SSL Certificate Audit](#tlsssl-certificate-audit)
- [SCTP Network Scanning](#sctp-network-scanning)
- [Anonymous Idle Scan](#anonymous-idle-scan)
- [Local Network Discovery](#local-network-discovery)
- [Distributed Scanning](#distributed-scanning)
- [Library Usage Examples](#library-usage-examples)

## Basic Scanning

### Quick Host Scan

```bash
# Default SYN scan on a single host
spidermap -sS 192.168.1.1

# Scan specific ports
spidermap -sS -p 22,80,443,8080 192.168.1.1

# Scan top 100 ports (fast)
spidermap -F 192.168.1.1
```

### Subnet Scan

```bash
# Scan entire /24 subnet
spidermap -sS 192.168.1.0/24

# Scan a range of hosts
spidermap -sS 192.168.1.1-254

# Scan multiple subnets
spidermap -sS 192.168.1.0/24 10.0.0.0/24 172.16.0.0/24
```

### Without Root Privileges

```bash
# TCP Connect scan (no root needed)
spidermap -sT 192.168.1.1

# TCP Connect with service detection
spidermap -sT -sV 192.168.1.1
```

## Comprehensive Network Audit

Full audit with service detection, OS fingerprinting, and all output formats:

```bash
spidermap -sS -sV -O -T4 -oA audit 192.168.1.0/24
```

This produces:
- `audit.json` - Machine-readable JSON
- `audit.xml` - Structured XML
- `audit.csv` - Spreadsheet-compatible CSV
- `audit.nmap` - Human-readable text

### Detailed Audit with Verbosity

```bash
spidermap -sS -sV -O -T4 -v --reason \
  -oJ audit.json -oX audit.xml \
  192.168.1.0/24
```

### Audit with TLS Analysis

```bash
spidermap -sS -sV -O --tls-analyze -T4 \
  -oJ full_audit.json 192.168.1.0/24
```

## Stealth Scan with IDS Evasion

### Basic Stealth

```bash
# Slow timing with randomized order
spidermap -sS -T1 --randomize-hosts --randomize-ports 192.168.1.1
```

### Advanced Evasion

```bash
# Decoy addresses, slow timing, fragmented packets
spidermap -sS -T1 --scan-delay 1000 \
  --randomize-hosts \
  -D 10.0.0.1,10.0.0.2,ME,10.0.0.3 \
  -f \
  192.168.1.1
```

### FIN Scan (Bypass Simple Firewalls)

```bash
# FIN scan - some firewalls don't inspect FIN packets
spidermap -sF -T2 192.168.1.1
```

### XMAS Scan

```bash
# XMAS scan - FIN+PSH+URG flags
spidermap -sX -T2 192.168.1.1
```

### NULL Scan

```bash
# NULL scan - no TCP flags set
spidermap -sN -T2 192.168.1.1
```

## Vulnerability Assessment

### Basic Vulnerability Check

```bash
spidermap -sS -sV --vuln-check -oJ vuln.json 192.168.1.0/24
```

Checks for:
- Anonymous FTP access
- Default credentials
- Heartbleed vulnerability
- Weak TLS ciphers
- SSL POODLE vulnerability
- Open SMTP relay
- Dangerous HTTP methods
- Missing security headers

### TLS-Focused Assessment

```bash
spidermap -sS -sV --tls-analyze --vuln-check \
  -p 443,8443,993,995,465 \
  -oJ tls_audit.json 192.168.1.0/24
```

### Vulnerability Report with Notifications

```bash
spidermap -sS -sV --vuln-check \
  --push-webhook \
  --webhook-url https://hooks.slack.com/services/T.../B.../xxx \
  192.168.1.0/24
```

## Real-Time Monitoring Dashboard

### WebSocket Server

```bash
# Start scan with WebSocket push
spidermap -sS -sV \
  --push-websocket --websocket-port 8080 \
  --stats-every 1000 \
  192.168.1.0/24
```

Connect a WebSocket client to `ws://localhost:8080` to receive real-time JSON updates:

```javascript
const ws = new WebSocket('ws://localhost:8080');
ws.onmessage = (event) => {
    const data = JSON.parse(event.data);
    console.log(`Host: ${data.ip}, Port: ${data.port}, State: ${data.state}`);
};
```

### HTTP Callback

```bash
# Send results to a collector service
spidermap -sS -sV \
  --push-http \
  --http-callback-url http://collector:9000/api/results \
  192.168.1.0/24
```

### TCP Stream

```bash
# Stream results to a TCP listener
spidermap -sS --push-tcp 192.168.1.0/24
```

### Slack Notifications

```bash
spidermap -sS -sV \
  --push-webhook \
  --webhook-url https://hooks.slack.com/services/T.../B.../xxx \
  192.168.1.0/24
```

## Network Topology Mapping

### Basic Topology

```bash
# Map network and export to DOT format
spidermap -sS --topology --topology-export-dot network.dot 192.168.1.0/24

# Convert to PNG (requires Graphviz)
dot -Tpng network.dot -o network.png
```

### Topology with Service Detection

```bash
spidermap -sS -sV -O --topology \
  --topology-export-dot detailed_network.dot \
  192.168.1.0/24
```

## Large-Scale Scanning

### Scanning a /16 Network

```bash
# Aggressive timing for speed
spidermap -sS -T4 -F --randomize-hosts \
  -oJ large_scan.json \
  10.0.0.0/16
```

### Scanning with Resume

```bash
# Start scan (can be interrupted)
spidermap -sS -T4 --resume scan_state.dat 10.0.0.0/16

# Resume from saved state
spidermap -sS -T4 --resume scan_state.dat --resume-restore 10.0.0.0/16
```

### Target File with Exclusions

```bash
# targets.txt
# 192.168.1.0/24
# 10.0.0.0/16
# 172.16.0.1-100

# exclude.txt
# 192.168.1.1
# 10.0.0.254

spidermap -sS -iL targets.txt --excludefile exclude.txt -T4
```

## UDP Service Discovery

### Common UDP Ports

```bash
spidermap -sU -p 53,67,68,69,123,161,162,500,514,1194 \
  192.168.1.0/24
```

### UDP with Service Detection

```bash
spidermap -sU -sV --top-ports 100 -T4 \
  -oJ udp_services.json 192.168.1.0/24
```

Note: UDP scanning is inherently slower than TCP due to protocol behavior. Use `-T2` or lower for accurate results.

## Firewall Rule Mapping

### ACK Scan

```bash
# Map firewall rules with ACK scan
spidermap -sA -T3 192.168.1.0/24

# Results show:
# - "unfiltered" = port reachable through firewall
# - "filtered" = port blocked by firewall
```

### Window Scan

```bash
# ACK scan + window field analysis
spidermap -sW -T3 192.168.1.0/24
```

### Combined Firewall Analysis

```bash
# SYN scan + ACK scan comparison
spidermap -sS -oJ syn_results.json 192.168.1.1
spidermap -sA -oJ ack_results.json 192.168.1.1
```

## OS Detection Survey

### Single Host

```bash
spidermap -sS -O -sV 192.168.1.1
```

### Network-Wide OS Survey

```bash
spidermap -sS -O -T4 -oJ os_survey.json 192.168.1.0/24
```

### OS Detection with Verbosity

```bash
spidermap -sS -O -v --reason 192.168.1.1
```

## TLS/SSL Certificate Audit

### Certificate Analysis

```bash
spidermap -sS -p 443,8443,993,995,465 --tls-analyze \
  -oJ tls_report.json 192.168.1.0/24
```

Reports include:
- TLS/SSL version negotiated
- Cipher suite selected
- Certificate subject and issuer
- Validity period (expired/not-yet-valid)
- Self-signed detection
- Subject Alternative Names (SANs)
- Key size and signature algorithm

## SCTP Network Scanning

### SCTP INIT Scan

```bash
spidermap -sY -p 2905,2944,2945,3863,3864 192.168.1.1
```

### SCTP COOKIE-ECHO Scan

```bash
spidermap -sZ -p 2905,2944,2945,3863,3864 192.168.1.1
```

## Anonymous Idle Scan

### Using a Zombie Host

```bash
# Idle scan through a zombie host (must have predictable IP IDs)
spidermap -sI zombie.example.com -p 22,80,443 target.example.com
```

The idle scan never sends packets directly from your IP to the target, providing anonymity.

## Local Network Discovery

### ARP Discovery

```bash
# Discover hosts on local network via ARP
spidermap -PR 192.168.1.0/24
```

### ICMP Discovery

```bash
# Ping sweep
spidermap -PE 192.168.1.0/24

# Timestamp request (some hosts respond to this but not echo)
spidermap -PP 192.168.1.0/24

# Netmask request (reveals subnet information)
spidermap -PM 192.168.1.0/24
```

### Combined Discovery

```bash
# Use multiple discovery methods
spidermap -PR -PE -PP 192.168.1.0/24
```

## Distributed Scanning

### Sharding Across Multiple Machines

```bash
# Machine 1 (shard 0 of 4)
spidermap -sS -T4 --shard-index 0 --shard-total 4 10.0.0.0/16

# Machine 2 (shard 1 of 4)
spidermap -sS -T4 --shard-index 1 --shard-total 4 10.0.0.0/16

# Machine 3 (shard 2 of 4)
spidermap -sS -T4 --shard-index 2 --shard-total 4 10.0.0.0/16

# Machine 4 (shard 3 of 4)
spidermap -sS -T4 --shard-index 3 --shard-total 4 10.0.0.0/16
```

Each machine scans a disjoint subset of the target space using cryptographic permutation.

## Library Usage Examples

### Basic C Program

```c
#include <spidermap/core.h>
#include <spidermap/config.h>
#include <stdio.h>
#include <arpa/inet.h>

static void on_port(const sp_port_result_t *port, const sp_addr_t *host, void *ud) {
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &host->sa.v4.sin_addr, ip, sizeof(ip));
    printf("%s:%d %s %s\n", ip, port->port, port->service,
           sp_port_state_str(port->state));
}

int main(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 1;

    sp_config_t *cfg = (sp_config_t *)sp_get_config(ctx);
    cfg->scan_type = SP_SCAN_SYN;
    cfg->timing = SP_TIMING_NORMAL;

    sp_add_target(ctx, "192.168.1.1");
    sp_add_port(ctx, "22,80,443");
    sp_set_callback_port(ctx, on_port, NULL);

    sp_err_t err = sp_scan_run(ctx);
    if (err != SP_OK)
        fprintf(stderr, "Scan failed: %s\n", sp_err_str(err));

    sp_destroy(ctx);
    return 0;
}
```

### Async Scan with Progress

```c
#include <spidermap/core.h>
#include <spidermap/config.h>
#include <stdio.h>
#include <unistd.h>

static void on_progress(double pct, uint64_t done, uint64_t total, void *ud) {
    printf("\r%.1f%% (%lu/%lu)", pct * 100, done, total);
    fflush(stdout);
}

int main(void) {
    sp_ctx_t *ctx = sp_create();
    sp_config_t *cfg = (sp_config_t *)sp_get_config(ctx);
    cfg->scan_type = SP_SCAN_CONNECT;

    sp_add_target(ctx, "192.168.1.0/24");
    sp_add_port(ctx, "22,80,443");
    sp_set_callback_progress(ctx, on_progress, NULL);

    sp_scan_start(ctx);

    while (sp_scan_running(ctx)) {
        usleep(100000);
    }

    printf("\nDone. %lu hosts up, %lu open ports\n",
           sp_hosts_up(ctx), sp_ports_open(ctx));

    sp_destroy(ctx);
    return 0;
}
```

### Compilation

```bash
gcc -o scanner scanner.c -lspidermap -lpthread -ldl
```

## See Also

- [Usage](Usage.md) - Complete command-line reference
- [Scan Types](ScanTypes.md) - Detailed scan type documentation
- [Performance](Performance.md) - Performance tuning tips
- [API Reference](API.md) - Library API documentation
