# Usage Guide

Complete reference for SpiderMap command-line options and usage patterns.

## Table of Contents

- [Basic Syntax](#basic-syntax)
- [Scan Type Options](#scan-type-options)
- [Target Specification](#target-specification)
- [Port Specification](#port-specification)
- [Timing and Performance](#timing-and-performance)
- [Service and OS Detection](#service-and-os-detection)
- [Output Options](#output-options)
- [Push and Real-Time](#push-and-real-time)
- [Evasion and Spoofing](#evasion-and-spoofing)
- [Topology Mapping](#topology-mapping)
- [Plugin Options](#plugin-options)
- [General Options](#general-options)
- [Configuration File](#configuration-file)
- [Exit Codes](#exit-codes)

## Basic Syntax

```
spidermap [scan-type] [options] <target-specification>
```

If no scan type is specified, TCP SYN scan (`-sS`) is used as the default. Root privileges are required for raw packet scan types.

```bash
# These are equivalent
spidermap -sS 192.168.1.1
spidermap 192.168.1.1
```

## Scan Type Options

| Flag | Long Option | Description | Requires Root |
|------|-------------|-------------|:---:|
| `-sS` | `--syn-scan` | TCP SYN half-open scan (default) | Yes |
| `-sT` | `--connect-scan` | TCP full connect scan | No |
| `-sA` | `--ack-scan` | TCP ACK scan for firewall mapping | Yes |
| `-sW` | `--window-scan` | TCP Window scan (ACK + window analysis) | Yes |
| `-sF` | `--fin-scan` | TCP FIN stealth probe | Yes |
| `-sN` | `--null-scan` | TCP NULL scan (no flags) | Yes |
| `-sX` | `--xmas-scan` | TCP XMAS scan (FIN+PSH+URG) | Yes |
| `-sU` | `--udp-scan` | UDP probe scan | Yes |
| `-sY` | `--sctp-init-scan` | SCTP INIT half-open scan | Yes |
| `-sZ` | `--sctp-cookie-scan` | SCTP COOKIE-ECHO stealth scan | Yes |
| `-sI <zombie>` | `--idle-scan <zombie>` | Idle/zombie scan (anonymous) | Yes |
| `-sO` | `--proto-scan` | IP protocol detection | Yes |
| `-sM` | *(Maimon)* | FIN+ACK scan (Maimon technique) | Yes |
| `-PE` | `--icmp-echo` | ICMP Echo request discovery | Yes |
| `-PP` | `--icmp-timestamp` | ICMP Timestamp request discovery | Yes |
| `-PM` | `--icmp-netmask` | ICMP Netmask request discovery | Yes |
| `-PR` | `--arp` | ARP discovery for local network | Yes |

See [Scan Types](ScanTypes.md) for detailed explanations of each scan type.

## Target Specification

SpiderMap accepts multiple target formats:

```bash
# Single host
spidermap 192.168.1.1

# CIDR notation
spidermap 192.168.1.0/24
spidermap 10.0.0.0/16

# IP range
spidermap 192.168.1.1-254

# Hostname
spidermap scanme.example.com

# Multiple targets (comma-separated)
spidermap 192.168.1.1,192.168.1.2,192.168.1.3

# Mixed formats
spidermap 192.168.1.0/24 10.0.0.1-100 scanme.example.com
```

### Target Options

| Flag | Long Option | Description |
|------|-------------|-------------|
| `-iL <file>` | `--input-file <file>` | Read targets from file (one per line) |
| | `--exclude <targets>` | Exclude targets (same formats) |
| | `--excludefile <file>` | Exclude targets from file |

### Target File Format

```
# targets.txt - one target per line, # for comments
192.168.1.0/24
10.0.0.1-100
scanme.example.com
172.16.0.0/16
```

```bash
spidermap -iL targets.txt --excludefile exclude.txt
```

## Port Specification

| Flag | Long Option | Description |
|------|-------------|-------------|
| `-p <ports>` | `--ports <ports>` | Specific ports to scan |
| | `--top-ports <n>` | Scan top N most common ports |
| | `--all-ports` | Scan all 65535 ports |
| `-F` | `--fast` | Fast scan (top 100 ports) |

### Port Specification Formats

```bash
# Individual ports
spidermap -p 22,80,443 192.168.1.1

# Port range
spidermap -p 1-1024 192.168.1.1

# Mixed
spidermap -p 22,80,443,8000-9000 192.168.1.1

# Top N ports
spidermap --top-ports 200 192.168.1.1

# All ports
spidermap --all-ports 192.168.1.1

# Fast scan (top 100)
spidermap -F 192.168.1.1
```

## Timing and Performance

### Timing Templates

| Flag | Name | Packets/sec | Use Case |
|------|------|-------------|----------|
| `-T0` | Paranoid | ~10 | IDS evasion, extremely slow |
| `-T1` | Sneaky | ~100 | IDS evasion, very slow |
| `-T2` | Polite | ~500 | Reduce network impact |
| `-T3` | Normal | ~1000 | Default balanced scan |
| `-T4` | Aggressive | ~5000 | Fast scans on reliable networks |
| `-T5` | Insane | ~10000+ | Maximum speed, may miss results |

### Fine-Grained Timing Options

| Flag | Long Option | Description |
|------|-------------|-------------|
| | `--min-rate <pps>` | Minimum packet rate |
| | `--max-rate <pps>` | Maximum packet rate |
| | `--min-parallelism <n>` | Minimum probe parallelism |
| | `--max-parallelism <n>` | Maximum probe parallelism |
| | `--host-timeout <ms>` | Per-host timeout in milliseconds |
| | `--scan-delay <ms>` | Delay between probes |

### Timing Examples

```bash
# Slow and stealthy
spidermap -sS -T1 --scan-delay 1000 192.168.1.0/24

# Maximum speed
spidermap -sS -T5 --min-rate 10000 192.168.1.0/24

# Rate-limited scan
spidermap -sS --max-rate 500 192.168.1.0/24

# Custom timeout
spidermap -sS --host-timeout 30000 192.168.1.0/24
```

See [Performance](Performance.md) for detailed tuning guidance.

## Service and OS Detection

| Flag | Long Option | Description |
|------|-------------|-------------|
| `-sV` | `--service-detect` | Detect service versions |
| `-O` | `--os-detect` | Detect operating system |
| | `--version-intensity <0-9>` | Version detection intensity (0=light, 9=heavy) |
| | `--tls-analyze` | Analyze TLS/SSL certificates |
| | `--vuln-check` | Run basic vulnerability checks |

### Detection Examples

```bash
# Service version detection
spidermap -sS -sV 192.168.1.1

# Full OS and service detection
spidermap -sS -sV -O 192.168.1.1

# TLS certificate analysis
spidermap -sS -sV --tls-analyze 192.168.1.1

# Vulnerability assessment
spidermap -sS -sV --tls-analyze --vuln-check 192.168.1.0/24
```

## Output Options

| Flag | Long Option | Description |
|------|-------------|-------------|
| `-oJ <file>` | `--output-json <file>` | JSON output |
| `-oX <file>` | `--output-xml <file>` | XML output |
| `-oC <file>` | `--output-csv <file>` | CSV output |
| `-oN <file>` | `--output-text <file>` | Human-readable text output |
| | `--output-ndjson <file>` | Newline-delimited JSON streaming |
| `-oA <base>` | `--output-all <base>` | All formats with given basename |
| `-v` | `--verbose` | Increase verbosity |
| `-d` | `--debug` | Debug mode |
| `-q` | `--quiet` | Quiet mode (minimal output) |
| | `--no-color` | Disable colored output |
| | `--reason` | Show reason for port state |
| | `--packet-trace` | Trace packets sent and received |

### Output Examples

```bash
# Single format
spidermap -sS -oJ result.json 192.168.1.1

# Multiple formats simultaneously
spidermap -sS -oJ result.json -oX result.xml -oC result.csv 192.168.1.1

# All formats (produces result.json, result.xml, result.csv, result.nmap)
spidermap -sS -oA result 192.168.1.1

# Verbose with reason codes
spidermap -sS -v --reason 192.168.1.1

# Debug with packet trace
spidermap -sS -d --packet-trace 192.168.1.1
```

See [Output Formats](OutputFormats.md) for detailed format documentation.

## Push and Real-Time

| Flag | Long Option | Description |
|------|-------------|-------------|
| | `--push-websocket` | Enable WebSocket push server |
| | `--websocket-port <port>` | WebSocket server port (default: 8080) |
| | `--push-http` | Enable HTTP callback |
| | `--http-callback-url <url>` | HTTP callback URL |
| | `--push-tcp` | Enable TCP stream push |
| | `--push-webhook` | Enable webhook push |
| | `--webhook-url <url>` | Webhook URL (Slack, Discord, Telegram) |
| | `--stats-every <ms>` | Progress update interval in ms |

### Push Examples

```bash
# WebSocket server for real-time dashboard
spidermap -sS --push-websocket --websocket-port 8080 192.168.1.0/24

# HTTP callback to collector service
spidermap -sS --push-http --http-callback-url http://collector:9000/api/results 192.168.1.0/24

# Slack notifications
spidermap -sS --push-webhook --webhook-url https://hooks.slack.com/services/T.../B.../xxx 192.168.1.0/24

# Progress updates every second
spidermap -sS --stats-every 1000 192.168.1.0/24
```

See [Push Mechanisms](PushMechanisms.md) for detailed push documentation.

## Evasion and Spoofing

| Flag | Long Option | Description |
|------|-------------|-------------|
| `-S <ip>` | `--spoof <ip>` | Spoof source IP address |
| `-D <ips>` | `--decoy <ip1,ip2,...>` | Use decoy addresses |
| `-f` | `--fragment` | Fragment packets |
| | `--mtu <size>` | Custom MTU for fragmentation |
| `-e <iface>` | `--interface <iface>` | Use specific network interface |
| | `--randomize-hosts` | Randomize target host order |
| | `--randomize-ports` | Randomize port scan order |

### Evasion Examples

```bash
# Decoy scan (use ME for your real IP)
spidermap -sS -D 10.0.0.1,10.0.0.2,ME,10.0.0.3 192.168.1.1

# Fragmented packets
spidermap -sS -f 192.168.1.1

# Custom MTU fragmentation
spidermap -sS --mtu 24 192.168.1.1

# Source IP spoofing
spidermap -sS -S 10.0.0.100 192.168.1.1

# Full stealth combination
spidermap -sS -T1 --scan-delay 1000 --randomize-hosts -D 10.0.0.1,10.0.0.2,ME 192.168.1.1
```

See [Security](Security.md) for legal considerations and best practices.

## Topology Mapping

| Flag | Long Option | Description |
|------|-------------|-------------|
| | `--topology` | Enable network topology mapping |
| | `--topology-export-dot <file>` | Export topology as Graphviz DOT |

### Topology Examples

```bash
# Map and export to DOT
spidermap -sS --topology --topology-export-dot network.dot 192.168.1.0/24

# Convert DOT to PNG (requires Graphviz)
dot -Tpng network.dot -o network.png
```

See [Topology](Topology.md) for detailed topology mapping documentation.

## Plugin Options

| Flag | Long Option | Description |
|------|-------------|-------------|
| | `--plugin <name>` | Load a named plugin |
| | `--plugin-dir <dir>` | Set plugin search directory |

### Plugin Examples

```bash
# Load a plugin
spidermap --plugin http_enum --plugin-dir /usr/local/lib/spidermap/plugins -sS 192.168.1.0/24

# Load multiple plugins
spidermap --plugin example --plugin http_enum -sS -sV 192.168.1.0/24
```

See [Plugins](Plugins.md) for plugin development documentation.

## General Options

| Flag | Long Option | Description |
|------|-------------|-------------|
| `-h` | `--help` | Show help message |
| `-V` | `--version` | Show version |
| | `--data-dir <dir>` | Data directory path |
| | `--log-file <file>` | Log to file |
| | `--log-level <level>` | Log level: error, warn, info, debug, trace |

## Configuration File

SpiderMap can read configuration from a file:

```ini
# spidermap.conf
scan_type = syn
timing = normal
ports = 22,80,443,8080
output_json = results.json
verbose = true
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Invalid arguments |
| 3 | Permission denied |
| 4 | Network error |
| 5 | Timeout |

## See Also

- [Scan Types](ScanTypes.md) - Detailed scan type documentation
- [Output Formats](OutputFormats.md) - Output format reference
- [Performance](Performance.md) - Performance tuning
- [Examples](Examples.md) - Practical usage examples
