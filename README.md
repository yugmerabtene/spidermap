# SpiderMap

**High-Performance Network Scanner with Real-Time Push Capabilities**

SpiderMap is a next-generation network scanner written in pure C, combining the speed of raw packet scanners with the depth of service detection tools. Built for security professionals, network administrators, and researchers who demand performance without compromise.

## Features

### Core Capabilities

- **Multi-Mode Scanning**: Fast mode (raw packets, 5M+ pps), Deep mode (service detection), Adaptive mode (automatic switching)
- **17 Scan Types**: TCP SYN, Connect, ACK, Window, FIN, NULL, XMAS, UDP, SCTP, ICMP, ARP, Idle, IP Protocol, and more
- **Service Detection**: Identify 100+ services with version information and banner grabbing
- **OS Fingerprinting**: TCP/IP stack analysis for Linux, Windows, macOS, BSD, Cisco, and more
- **TLS Analysis**: Certificate extraction, protocol detection, vulnerability checks
- **Real-Time Push**: WebSocket server, HTTP callbacks, TCP streaming, webhooks (Slack, Discord, Telegram)
- **Network Topology**: Automatic network mapping with Graphviz DOT export
- **Plugin System**: Dynamic plugin loading via `dlopen()` for extensibility
- **Multi-Threaded**: True parallel scanning with lock-free ring buffers
- **Zero Dependencies**: Pure C11 implementation, no external libraries required

### Performance

- **Mode FAST**: >5M packets/second on 1GbE (without PF_RING)
- **Mode DEEP**: 1000 ports/second/host with service detection
- **Memory**: <50MB for /16 network scans
- **Startup**: <100ms initialization

### Scan Types

| Flag | Scan Type | Description |
|------|-----------|-------------|
| `-sS` | TCP SYN | Half-open scan, stealthy and fast |
| `-sT` | TCP Connect | Full handshake, no root required |
| `-sA` | TCP ACK | Firewall mapping |
| `-sW` | TCP Window | ACK + window field analysis |
| `-sF` | TCP FIN | Stealth FIN probe |
| `-sN` | TCP NULL | No flags set |
| `-sX` | TCP XMAS | FIN+PSH+URG flags |
| `-sU` | UDP | UDP probe with ICMP detection |
| `-sY` | SCTP INIT | SCTP half-open scan |
| `-sZ` | SCTP COOKIE | SCTP stealth scan |
| `-PE` | ICMP Echo | Ping discovery |
| `-PP` | ICMP Timestamp | Timestamp request |
| `-PM` | ICMP Netmask | Address mask request |
| `-PR` | ARP | Local network discovery |
| `-sI` | Idle | Zombie scan (anonymous) |
| `-sO` | IP Protocol | Protocol detection |
| `-sM` | Maimon | FIN+ACK scan |

## Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap

# Build
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)

# Install (optional)
sudo make install
```

### Using Docker

```bash
# Build image
docker build -t spidermap .

# Run scan
docker run --rm --net=host spidermap -sS 192.168.1.0/24
```

### Package Managers

```bash
# Ubuntu/Debian (coming soon)
sudo apt install spidermap

# macOS (coming soon)
brew install spidermap

# Arch Linux (coming soon)
pacman -S spidermap
```

## Quick Start

### Basic Port Scan

```bash
# SYN scan on common ports
spidermap -sS 192.168.1.1

# Scan specific ports
spidermap -sS -p 22,80,443,8080 192.168.1.1

# Scan entire subnet
spidermap -sS 192.168.1.0/24
```

### Service Detection

```bash
# Detect services and versions
spidermap -sS -sV 192.168.1.1

# Deep scan with OS detection
spidermap -sS -sV -O 192.168.1.1
```

### Output Formats

```bash
# JSON output
spidermap -sS -oJ result.json 192.168.1.1

# XML output
spidermap -sS -oX result.xml 192.168.1.1

# CSV output
spidermap -sS -oC result.csv 192.168.1.1

# Multiple formats
spidermap -sS -oJ result.json -oX result.xml -oC result.csv 192.168.1.1
```

### Real-Time Push

```bash
# WebSocket server on port 8080
spidermap -sS --push-websocket --websocket-port 8080 192.168.1.0/24

# HTTP callback
spidermap -sS --push-http --http-callback-url http://collector:9000/api/results 192.168.1.0/24

# Slack webhook
spidermap -sS --push-webhook --webhook-url https://hooks.slack.com/services/... 192.168.1.0/24
```

### Network Topology

```bash
# Map network topology
spidermap -sS --topology --topology-export-dot network.dot 192.168.1.0/24

# Visualize with Graphviz
dot -Tpng network.dot -o network.png
```

## Usage

### Command-Line Options

#### Scan Options

```
-sS, --syn-scan              TCP SYN scan (default)
-sT, --connect-scan          TCP Connect scan
-sU, --udp-scan              UDP scan
-sA, --ack-scan              TCP ACK scan
-sW, --window-scan           TCP Window scan
-sF, --fin-scan              TCP FIN scan
-sN, --null-scan             TCP NULL scan
-sX, --xmas-scan             TCP XMAS scan
-sY, --sctp-init-scan        SCTP INIT scan
-sZ, --sctp-cookie-scan      SCTP COOKIE-ECHO scan
-sI, --idle-scan <zombie>    Idle/Zombie scan
-sO, --proto-scan            IP protocol scan
-PE, --icmp-echo             ICMP Echo discovery
-PP, --icmp-timestamp        ICMP Timestamp discovery
-PM, --icmp-netmask          ICMP Netmask discovery
-PR, --arp                   ARP discovery
```

#### Target Specification

```
-p, --ports <ports>          Ports to scan (e.g., 22,80,443,8000-9000)
--top-ports <n>              Scan top N most common ports
--all-ports                  Scan all 65535 ports
-F, --fast                   Fast scan (top 100 ports)
-iL, --input-file <file>     Read targets from file
--exclude <targets>          Exclude targets
--excludefile <file>         Exclude targets from file
```

#### Timing and Performance

```
-T0, --timing-paranoid       Paranoid timing (5 min between probes)
-T1, --timing-sneaky         Sneaky timing (15 sec between probes)
-T2, --timing-polite         Polite timing
-T3, --timing-normal         Normal timing (default)
-T4, --timing-aggressive     Aggressive timing
-T5, --timing-insane         Insane timing (very fast)
--min-rate <pps>             Minimum packets per second
--max-rate <pps>             Maximum packets per second
--min-parallelism <n>        Minimum probe parallelism
--max-parallelism <n>        Maximum probe parallelism
--host-timeout <ms>          Host timeout in milliseconds
--scan-delay <ms>            Delay between probes
```

#### Service and OS Detection

```
-sV, --service-detect        Detect service versions
-O, --os-detect              Detect operating system
--version-intensity <0-9>    Version detection intensity
--tls-analyze                Analyze TLS/SSL certificates
--vuln-check                 Basic vulnerability checks
```

#### Output

```
-oJ, --output-json <file>    JSON output
-oX, --output-xml <file>     XML output
-oC, --output-csv <file>     CSV output
-oN, --output-text <file>    Text output
--output-ndjson <file>       NDJSON streaming output
-oA, --output-all <basename> All formats with basename
-v, --verbose                Increase verbosity
-d, --debug                  Debug mode
-q, --quiet                  Quiet mode
--no-color                   Disable colored output
--reason                     Show reason for port state
--packet-trace               Trace packets sent/received
```

#### Push and Real-Time

```
--push-websocket             Enable WebSocket push
--websocket-port <port>      WebSocket server port (default: 8080)
--push-http                  Enable HTTP callback
--http-callback-url <url>    HTTP callback URL
--push-tcp                   Enable TCP stream push
--push-webhook               Enable webhook push
--webhook-url <url>          Webhook URL (Slack, Discord, etc.)
--stats-every <ms>           Progress update interval
```

#### Advanced

```
--topology                   Enable network topology mapping
--topology-export-dot <file> Export topology to DOT format
--plugin <name>              Load plugin
--plugin-dir <dir>           Plugin directory
-S, --spoof <ip>             Spoof source IP address
-D, --decoy <ip1,ip2,...>    Use decoy addresses
-f, --fragment               Fragment packets
--mtu <size>                 Custom MTU for fragmentation
-e, --interface <iface>      Use specific network interface
--randomize-hosts            Randomize target order
--randomize-ports            Randomize port order
```

#### General

```
-h, --help                   Show help
-V, --version                Show version
--data-dir <dir>             Data directory path
--log-file <file>            Log to file
--log-level <level>          Log level (error,warn,info,debug,trace)
```

### Timing Templates

SpiderMap provides 6 timing templates (T0-T5) that control scan speed:

| Template | Name | Packets/sec | Use Case |
|----------|------|-------------|----------|
| T0 | Paranoid | ~10 | IDS evasion, extremely slow |
| T1 | Sneaky | ~100 | IDS evasion, very slow |
| T2 | Polite | ~500 | Reduce network impact |
| T3 | Normal | ~1000 | Default balanced |
| T4 | Aggressive | ~5000 | Fast scans on reliable networks |
| T5 | Insane | ~10000+ | Maximum speed, may miss results |

### Examples

#### Comprehensive Network Audit

```bash
spidermap -sS -sV -O -T4 -oA audit 192.168.1.0/24
```

This performs:
- SYN scan for speed
- Service version detection
- OS fingerprinting
- Aggressive timing
- All output formats (audit.json, audit.xml, audit.csv, audit.nmap)

#### Stealth Scan with IDS Evasion

```bash
spidermap -sS -T1 --scan-delay 1000 --randomize-hosts -D 10.0.0.1,10.0.0.2,ME 192.168.1.1
```

This performs:
- SYN scan
- Sneaky timing (15s between probes)
- 1-second delay between probes
- Randomized host order
- Decoy addresses for anonymity

#### Real-Time Monitoring Dashboard

```bash
spidermap -sS -sV --push-websocket --websocket-port 8080 --stats-every 1000 192.168.1.0/24
```

Connect to `ws://localhost:8080` to receive real-time JSON updates.

#### Vulnerability Assessment

```bash
spidermap -sS -sV --tls-analyze --vuln-check -oJ vuln.json 192.168.1.0/24
```

This performs:
- Port scan with service detection
- TLS certificate analysis
- Basic vulnerability checks
- JSON output for further processing

## Library Usage

SpiderMap can be used as a C library for integration into other tools.

### Basic Example

```c
#include <spidermap/core.h>
#include <spidermap/config.h>
#include <stdio.h>

void on_port_found(const sp_port_result_t *port, const sp_addr_t *host, void *ud) {
    printf("Port %d %s on host\n", port->port, sp_port_state_str(port->state));
}

int main(void) {
    sp_ctx_t *ctx = sp_create();
    if (!ctx) return 1;

    sp_config_t *cfg = (sp_config_t *)sp_get_config(ctx);
    cfg->scan_type = SP_SCAN_SYN;
    cfg->timing = SP_TIMING_NORMAL;

    sp_add_target(ctx, "192.168.1.1");
    sp_add_port(ctx, "22,80,443");
    sp_set_callback_port(ctx, on_port_found, NULL);

    sp_err_t err = sp_scan_run(ctx);
    if (err != SP_OK) {
        fprintf(stderr, "Scan failed: %s\n", sp_err_str(err));
    }

    sp_destroy(ctx);
    return 0;
}
```

### Compilation

```bash
gcc -o myscanner myscanner.c -lspidermap -lpthread -ldl
```

## Plugin Development

SpiderMap supports dynamic plugins for extending functionality.

### Plugin Structure

```c
#include <spidermap/plugin.h>

static int my_plugin_init(sp_ctx_t *ctx) {
    // Initialize plugin
    return SP_OK;
}

static int my_plugin_on_port(sp_ctx_t *ctx, const sp_port_result_t *port) {
    // Called for each open port
    return SP_OK;
}

static void my_plugin_cleanup(sp_ctx_t *ctx) {
    // Cleanup
}

SPIDERMAP_PLUGIN_EXPORT const sp_plugin_t spidermap_plugin = {
    .name = "my_plugin",
    .version = "1.0.0",
    .init = my_plugin_init,
    .on_port_found = my_plugin_on_port,
    .cleanup = my_plugin_cleanup
};
```

### Building a Plugin

```bash
gcc -shared -fPIC -o my_plugin.so my_plugin.c -I/usr/local/include
```

### Using a Plugin

```bash
spidermap --plugin my_plugin --plugin-dir /path/to/plugins -sS 192.168.1.1
```

## Output Formats

### JSON

```json
{
  "version": "1.0.0",
  "start_time": 1234567890,
  "end_time": 1234567900,
  "scan_type": "SYN",
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostname": "router.local",
      "state": "up",
      "os": "Linux 4.x",
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "8.2p1"
        }
      ]
    }
  ],
  "statistics": {
    "packets_sent": 1000,
    "packets_received": 500,
    "hosts_up": 10,
    "ports_open": 25
  }
}
```

### XML

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE spidermap>
<spidermap version="1.0.0">
  <scaninfo type="SYN" protocol="tcp"/>
  <host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostname name="router.local"/>
    <status state="up"/>
    <os>
      <osmatch name="Linux 4.x" accuracy="95"/>
    </os>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/>
      </port>
    </ports>
  </host>
</spidermap>
```

### CSV

```csv
ip,hostname,port,protocol,state,service,product,version
192.168.1.1,router.local,22,tcp,open,ssh,OpenSSH,8.2p1
192.168.1.1,router.local,80,tcp,open,http,nginx,1.18.0
```

## Architecture

### Multi-Threaded Design

SpiderMap uses a multi-threaded architecture for maximum performance:

```
┌─────────────────────────────────────────────────────────┐
│                      Main Thread                         │
│  (Configuration, Target Parsing, Result Aggregation)    │
└────────────────┬────────────────────────────────────────┘
                 │
    ┌────────────┼────────────┐
    │            │            │
    ▼            ▼            ▼
┌────────┐  ┌────────┐  ┌────────┐
│ Sender │  │Receiver│  │Analyzer│
│ Thread │  │ Thread │  │ Thread │
└────┬───┘  └────┬───┘  └────┬───┘
     │           │           │
     └───────────┴───────────┘
                 │
         ┌───────▼───────┐
         │  Ring Buffer  │
         │  (Lock-Free)  │
         └───────────────┘
```

- **Sender Thread**: Forges and sends packets at controlled rate
- **Receiver Thread**: Captures and classifies responses
- **Analyzer Thread**: Processes results, detects services/OS
- **Ring Buffers**: Lock-free inter-thread communication

### Cryptographic Permutation

SpiderMap uses AES-128 based permutation for scan order:

- Deterministic given seed
- Unpredictable scan pattern
- Supports sharding (distributed scanning)
- Resume capability (save/restore index)

### Congestion Control

TCP-inspired congestion control for adaptive timing:

- Slow start phase
- Congestion avoidance
- RTT estimation (Jacobson/Karels algorithm)
- Adaptive timeout calculation

## Performance Benchmarks

### Test Environment

- CPU: Intel i7-9700K
- RAM: 32GB
- Network: 1GbE
- OS: Ubuntu 24.04

### Results

| Scan Type | Targets | Ports | Time | Packets/sec |
|-----------|---------|-------|------|-------------|
| SYN (Fast) | /24 (256) | 1000 | 0.5s | 512,000 |
| SYN (Normal) | /24 (256) | 1000 | 2.0s | 128,000 |
| Connect | /24 (256) | 1000 | 5.0s | 51,200 |
| UDP | /24 (256) | 100 | 10.0s | 2,560 |
| SYN + Service | /24 (256) | 100 | 15.0s | 1,700 |

### Memory Usage

| Scan Scope | Memory |
|------------|--------|
| Single host | 5MB |
| /24 network | 15MB |
| /16 network | 45MB |
| /8 network | 200MB |

## Security Considerations

### Legal

**WARNING**: Scanning networks without authorization is illegal in most jurisdictions. Only scan networks you own or have explicit permission to scan.

### Best Practices

1. **Authorization**: Always obtain written permission before scanning
2. **Rate Limiting**: Use appropriate timing templates to avoid disruption
3. **Scope**: Limit scans to necessary targets and ports
4. **Logging**: Keep logs of all scans for audit purposes
5. **Disclosure**: Report vulnerabilities responsibly

### Evasion

SpiderMap includes features for IDS/IPS evasion:

- Fragmentation (`-f`)
- Decoy addresses (`-D`)
- Source spoofing (`-S`)
- Timing manipulation (`-T0`, `--scan-delay`)
- Randomization (`--randomize-hosts`, `--randomize-ports`)

**Note**: These features should only be used in authorized penetration testing engagements.

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Development Setup

```bash
# Clone
git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap

# Build with tests
mkdir build && cd build
cmake .. -DSP_ENABLE_TESTS=ON -DCMAKE_BUILD_TYPE=Debug
make -j$(nproc)

# Run tests
ctest --output-on-failure

# Run benchmarks
./tests/benchmark/bench_scanner
```

### Code Style

SpiderMap uses `clang-format` for code formatting:

```bash
# Format code
find src include -name "*.c" -o -name "*.h" | xargs clang-format -i
```

### Testing

```bash
# Unit tests
ctest -R unit

# Integration tests
ctest -R integration

# Memory leak check
valgrind --leak-check=full ./spidermap -sS 127.0.0.1
```

## Documentation

Full documentation is available in the [Wiki](https://github.com/yugmerabtene/spidermap/wiki).

### Wiki Pages

- [Installation Guide](https://github.com/yugmerabtene/spidermap/wiki/Installation)
- [Usage Guide](https://github.com/yugmerabtene/spidermap/wiki/Usage)
- [Architecture](https://github.com/yugmerabtene/spidermap/wiki/Architecture)
- [API Reference](https://github.com/yugmerabtene/spidermap/wiki/API)
- [Plugin Development](https://github.com/yugmerabtene/spidermap/wiki/Plugins)
- [Performance Tuning](https://github.com/yugmerabtene/spidermap/wiki/Performance)
- [Examples](https://github.com/yugmerabtene/spidermap/wiki/Examples)

## License

SpiderMap is released under the MIT License. See [LICENSE](LICENSE) for details.

## Disclaimer

SpiderMap is a security tool intended for authorized network assessment and penetration testing. The developers assume no liability for misuse of this software. Always obtain proper authorization before scanning any network.

## Credits

SpiderMap is inspired by the concepts and innovations of various network scanning tools, but is a completely independent implementation written from scratch in pure C.

## Links

- **Repository**: https://github.com/yugmerabtene/spidermap
- **Issues**: https://github.com/yugmerabtene/spidermap/issues
- **Wiki**: https://github.com/yugmerabtene/spidermap/wiki
- **Releases**: https://github.com/yugmerabtene/spidermap/releases
