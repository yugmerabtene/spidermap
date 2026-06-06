# SpiderMap Wiki

Welcome to the SpiderMap wiki. SpiderMap is a high-performance network scanner written in pure C11, designed for security professionals, network administrators, and researchers.

## Navigation

### Getting Started

- [Installation](Installation.md) - Build and install SpiderMap on Linux, macOS, Windows, or Docker
- [Usage](Usage.md) - Complete command-line reference with examples
- [Examples](Examples.md) - Practical recipes for common scanning scenarios

### Scan Reference

- [Scan Types](ScanTypes.md) - Detailed documentation of all 17 scan types
- [Output Formats](OutputFormats.md) - JSON, XML, CSV, Text, and NDJSON output
- [Push Mechanisms](PushMechanisms.md) - Real-time result delivery via WebSocket, HTTP, TCP, and webhooks

### Advanced Topics

- [Architecture](Architecture.md) - Internal design: multi-threading, ring buffers, congestion control, cryptographic permutation
- [API Reference](API.md) - Complete C library API for embedding SpiderMap
- [Plugin Development](Plugins.md) - Extend SpiderMap with dynamic plugins
- [Performance](Performance.md) - Timing templates, rate limiting, benchmarks, and optimization
- [Topology](Topology.md) - Network topology mapping and Graphviz export
- [Security](Security.md) - Legal considerations, evasion techniques, and best practices

### Support

- [Troubleshooting](Troubleshooting.md) - Common issues and solutions
- [Contributing](Contributing.md) - Code style, testing, and pull request guidelines

## Feature Overview

### Core Capabilities

| Feature | Description |
|---------|-------------|
| Multi-Mode Scanning | Fast mode (raw packets, 5M+ pps), Deep mode (service detection), Adaptive mode |
| 17 Scan Types | TCP SYN, Connect, ACK, Window, FIN, NULL, XMAS, UDP, SCTP, ICMP, ARP, Idle, IP Protocol, Maimon |
| Service Detection | Identify 100+ services with version information and banner grabbing |
| OS Fingerprinting | TCP/IP stack analysis for Linux, Windows, macOS, BSD, Cisco, and more |
| TLS Analysis | Certificate extraction, protocol detection, vulnerability checks |
| Real-Time Push | WebSocket server, HTTP callbacks, TCP streaming, webhooks (Slack, Discord, Telegram) |
| Network Topology | Automatic network mapping with Graphviz DOT export |
| Plugin System | Dynamic plugin loading via `dlopen()` for extensibility |
| Multi-Threaded | True parallel scanning with lock-free ring buffers |
| Zero Dependencies | Pure C11 implementation, no external libraries required |

### Performance Targets

| Metric | Value |
|--------|-------|
| Mode FAST throughput | >5M packets/second on 1GbE |
| Mode DEEP throughput | 1000 ports/second/host with service detection |
| Memory (/16 scan) | <50MB |
| Startup time | <100ms |

## Quick Start

```bash
# Clone and build
git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)

# Run a SYN scan
./spidermap -sS 192.168.1.0/24

# Service detection with JSON output
./spidermap -sS -sV -oJ result.json 192.168.1.1
```

## License

SpiderMap is released under the MIT License.
