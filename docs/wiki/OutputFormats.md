# Output Formats

SpiderMap supports five output formats for scan results. Multiple formats can be generated simultaneously.

## Table of Contents

- [Overview](#overview)
- [JSON Output](#json-output)
- [XML Output](#xml-output)
- [CSV Output](#csv-output)
- [Text Output](#text-output)
- [NDJSON Output](#ndjson-output)
- [Multiple Formats](#multiple-formats)
- [Output API](#output-api)
- [Customization](#customization)

## Overview

| Format | Flag | Extension | Machine-Readable | Streaming | Use Case |
|--------|------|-----------|:---:|:---:|----------|
| JSON | `-oJ` | `.json` | Yes | No | API integration, automation |
| XML | `-oX` | `.xml` | Yes | No | Structured data exchange |
| CSV | `-oC` | `.csv` | Yes | No | Spreadsheet analysis |
| Text | `-oN` | `.nmap` | No | No | Human-readable reports |
| NDJSON | | `.ndjson` | Yes | Yes | Real-time streaming |

## JSON Output

### Command

```bash
spidermap -sS -oJ result.json 192.168.1.1
```

### Structure

```json
{
  "version": "1.0.0",
  "start_time": 1234567890,
  "end_time": 1234567900,
  "scan_type": "SYN",
  "command_line": "spidermap -sS -sV -oJ result.json 192.168.1.1",
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostname": "router.local",
      "state": "up",
      "mac": "AA:BB:CC:DD:EE:FF",
      "os": {
        "name": "Linux 4.x",
        "vendor": "Linux",
        "accuracy": 0.95
      },
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "8.2p1",
          "extra": "Ubuntu 4ubuntu0.5",
          "banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
          "confidence": 0.9,
          "ttl": 64
        },
        {
          "port": 80,
          "protocol": "tcp",
          "state": "open",
          "service": "http",
          "product": "nginx",
          "version": "1.18.0",
          "extra": "",
          "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0",
          "confidence": 0.85,
          "ttl": 64
        }
      ],
      "scan_time_us": 1500000
    }
  ],
  "statistics": {
    "packets_sent": 1000,
    "packets_received": 500,
    "bytes_sent": 60000,
    "bytes_received": 30000,
    "avg_pps": 128000.0,
    "hosts_up": 10,
    "hosts_total": 256,
    "ports_open": 25,
    "ports_total": 1000
  }
}
```

### Fields

| Field | Type | Description |
|-------|------|-------------|
| `version` | string | SpiderMap version |
| `start_time` | integer | Unix timestamp of scan start |
| `end_time` | integer | Unix timestamp of scan end |
| `scan_type` | string | Scan type name |
| `command_line` | string | Original command line |
| `hosts` | array | Array of host results |
| `hosts[].ip` | string | IP address |
| `hosts[].hostname` | string | Resolved hostname |
| `hosts[].state` | string | Host state (up/down) |
| `hosts[].mac` | string | MAC address (if available) |
| `hosts[].os` | object | OS detection result |
| `hosts[].ports` | array | Array of port results |
| `hosts[].ports[].port` | integer | Port number |
| `hosts[].ports[].protocol` | string | Protocol (tcp/udp/sctp) |
| `hosts[].ports[].state` | string | Port state |
| `hosts[].ports[].service` | string | Service name |
| `hosts[].ports[].product` | string | Product name |
| `hosts[].ports[].version` | string | Version string |
| `hosts[].ports[].confidence` | float | Detection confidence (0-1) |
| `statistics` | object | Scan statistics |

## XML Output

### Command

```bash
spidermap -sS -oX result.xml 192.168.1.1
```

### Structure

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE spidermap>
<spidermap version="1.0.0">
  <scaninfo type="SYN" protocol="tcp" numservices="1000"/>
  <runstats>
    <started time="1234567890"/>
    <finished time="1234567900" elapsed="10.0"/>
    <summary hosts="256" up="10" down="246"/>
  </runstats>
  <host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostname name="router.local"/>
    <status state="up"/>
    <mac addr="AA:BB:CC:DD:EE:FF" vendor="Cisco"/>
    <os>
      <osmatch name="Linux 4.x" accuracy="95"/>
    </os>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" ttl="64"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"
                 extrainfo="Ubuntu 4ubuntu0.5" conf="9"/>
        <banner>SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5</banner>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" ttl="64"/>
        <service name="http" product="nginx" version="1.18.0" conf="8"/>
      </port>
    </ports>
    <times srtt="1500" rttvar="500" to="100000"/>
  </host>
</spidermap>
```

### Elements

| Element | Description |
|---------|-------------|
| `<spidermap>` | Root element with version attribute |
| `<scaninfo>` | Scan type and protocol information |
| `<runstats>` | Scan timing and summary statistics |
| `<host>` | Individual host result |
| `<address>` | Host IP address |
| `<hostname>` | Resolved hostname |
| `<status>` | Host up/down state |
| `<mac>` | MAC address and vendor |
| `<os>` | OS detection results |
| `<osmatch>` | OS match with accuracy percentage |
| `<ports>` | Container for port elements |
| `<port>` | Individual port with protocol and portid |
| `<state>` | Port state with reason and TTL |
| `<service>` | Service detection result |
| `<banner>` | Raw banner text |

## CSV Output

### Command

```bash
spidermap -sS -oC result.csv 192.168.1.1
```

### Structure

```csv
ip,hostname,port,protocol,state,service,product,version,extra,confidence,ttl
192.168.1.1,router.local,22,tcp,open,ssh,OpenSSH,8.2p1,Ubuntu 4ubuntu0.5,0.9,64
192.168.1.1,router.local,80,tcp,open,http,nginx,1.18.0,,0.85,64
192.168.1.1,router.local,443,tcp,open,https,nginx,1.18.0,,0.85,64
192.168.1.2,,22,tcp,open,ssh,OpenSSH,7.6p1,,0.8,64
192.168.1.2,,80,tcp,closed,,,,0.0,64
```

### Columns

| Column | Description |
|--------|-------------|
| `ip` | IP address of the host |
| `hostname` | Resolved hostname (may be empty) |
| `port` | Port number |
| `protocol` | Protocol (tcp, udp, sctp) |
| `state` | Port state (open, closed, filtered, etc.) |
| `service` | Detected service name |
| `product` | Product name |
| `version` | Version string |
| `extra` | Extra information |
| `confidence` | Detection confidence (0.0-1.0) |
| `ttl` | TTL from response packet |

### Importing CSV

```python
import csv
import pandas as pd

# Standard library
with open('result.csv') as f:
    reader = csv.DictReader(f)
    for row in reader:
        print(f"{row['ip']}:{row['port']} - {row['service']}")

# Pandas
df = pd.read_csv('result.csv')
open_ports = df[df['state'] == 'open']
print(open_ports.groupby('service').count())
```

## Text Output

### Command

```bash
spidermap -sS -oN result.nmap 192.168.1.1
```

### Structure

```
# SpiderMap 1.0.0 scan initiated Sat Jun 06 2026
# Scan type: SYN | Timing: Normal

Interesting ports on router.local (192.168.1.1):
Not shown: 997 closed ports
PORT    STATE SERVICE     VERSION
22/tcp  open  ssh         OpenSSH 8.2p1 Ubuntu 4ubuntu0.5
80/tcp  open  http        nginx 1.18.0
443/tcp open  https       nginx 1.18.0

OS details: Linux 4.x (95% confidence)
MAC Address: AA:BB:CC:DD:EE:FF (Cisco)

Interesting ports on 192.168.1.2:
Not shown: 998 closed ports
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 7.6p1
80/tcp open  http    Apache httpd 2.4.29

Scan done: 256 hosts scanned in 2.00 seconds
10 hosts up, 246 hosts down
1000 total ports scanned
Packets sent: 1000, Received: 500
```

### Sections

- **Header**: Version, scan type, timing template
- **Per-host**: Port listing with state, service, and version
- **OS detection**: OS match with confidence
- **MAC address**: Hardware vendor identification
- **Summary**: Total hosts, timing, packet counts

## NDJSON Output

### Command

```bash
spidermap -sS --output-ndjson stream.ndjson 192.168.1.0/24
```

### Structure

NDJSON (Newline-Delimited JSON) outputs one JSON object per line, enabling real-time streaming:

```json
{"type":"scan_start","version":"1.0.0","scan_type":"SYN","timestamp":1234567890}
{"type":"host_up","ip":"192.168.1.1","hostname":"router.local","timestamp":1234567891}
{"type":"port","ip":"192.168.1.1","port":22,"protocol":"tcp","state":"open","service":"ssh","product":"OpenSSH","version":"8.2p1"}
{"type":"port","ip":"192.168.1.1","port":80,"protocol":"tcp","state":"open","service":"http","product":"nginx","version":"1.18.0"}
{"type":"host_done","ip":"192.168.1.1","ports_open":3,"timestamp":1234567895}
{"type":"host_up","ip":"192.168.1.2","timestamp":1234567896}
{"type":"port","ip":"192.168.1.2","port":22,"protocol":"tcp","state":"open","service":"ssh"}
{"type":"host_done","ip":"192.168.1.2","ports_open":1,"timestamp":1234567898}
{"type":"scan_end","hosts_up":10,"hosts_total":256,"packets_sent":1000,"timestamp":1234567900}
```

### Event Types

| Type | Description |
|------|-------------|
| `scan_start` | Scan initiated |
| `host_up` | Host discovered as alive |
| `port` | Port result (emitted immediately when found) |
| `host_done` | All ports scanned for a host |
| `scan_end` | Scan completed with summary |

### Real-Time Processing

```bash
# Process results as they arrive
spidermap -sS --output-ndjson /dev/stdout 192.168.1.0/24 | \
  while read -r line; do
    type=$(echo "$line" | jq -r '.type')
    if [ "$type" = "port" ] && [ "$(echo "$line" | jq -r '.state')" = "open" ]; then
      ip=$(echo "$line" | jq -r '.ip')
      port=$(echo "$line" | jq -r '.port')
      echo "Found open port: $ip:$port"
    fi
  done
```

## Multiple Formats

Generate multiple output formats in a single scan:

```bash
# Two formats
spidermap -sS -oJ result.json -oX result.xml 192.168.1.1

# Three formats
spidermap -sS -oJ result.json -oX result.xml -oC result.csv 192.168.1.1

# All formats with basename
spidermap -sS -oA result 192.168.1.1
# Produces: result.json, result.xml, result.csv, result.nmap
```

## Output API

### Library Usage

```c
#include <spidermap/output.h>

// Create a JSON output writer
sp_output_writer_t *out = NULL;
sp_output_create(&out, SP_OUT_JSON, "result.json");

// Write scan header
sp_output_write_header(out, &scan_result);

// Write individual hosts
for (size_t i = 0; i < scan_result.host_count; i++) {
    sp_output_write_host(out, &scan_result.hosts[i]);
}

// Write footer and close
sp_output_write_footer(out, &scan_result);
sp_output_destroy(out);
```

### Output Writer Options

```c
// Set JSON style (pretty or compact)
sp_output_set_json_style(out, SP_JSON_PRETTY);
sp_output_set_json_style(out, SP_JSON_COMPACT);

// Enable/disable color (text output)
sp_output_set_color(out, true);

// Write to file descriptor
FILE *fp = fopen("output.json", "w");
sp_output_create_fp(&out, SP_OUT_JSON, fp);
```

### Format-Specific Writers

```c
// JSON
sp_output_json_write_header(out, &result);
sp_output_json_write_host(out, &host);
sp_output_json_write_footer(out, &result);

// XML
sp_output_xml_write_header(out, &result);
sp_output_xml_write_host(out, &host);
sp_output_xml_write_footer(out, &result);

// CSV
sp_output_csv_write_header(out, &result);
sp_output_csv_write_host(out, &host);
sp_output_csv_write_footer(out, &result);

// Text
sp_output_text_write_header(out, &result);
sp_output_text_write_host(out, &host);
sp_output_text_write_footer(out, &result);

// NDJSON (streaming, no header/footer)
sp_output_ndjson_write_host(out, &host);
sp_output_ndjson_write_scan(out, &result);
```

## Customization

### Verbosity Control

```bash
# Normal output
spidermap -sS 192.168.1.1

# Verbose (show scan progress)
spidermap -sS -v 192.168.1.1

# Debug (show internal details)
spidermap -sS -d 192.168.1.1

# Quiet (minimal output)
spidermap -sS -q 192.168.1.1
```

### Additional Output Options

```bash
# Show reason for port state
spidermap -sS --reason 192.168.1.1

# Trace packets
spidermap -sS --packet-trace 192.168.1.1

# Disable colors
spidermap -sS --no-color 192.168.1.1
```

## See Also

- [Usage](Usage.md) - Command-line output options
- [Push Mechanisms](PushMechanisms.md) - Real-time result delivery
- [API Reference](API.md) - Output writer API
