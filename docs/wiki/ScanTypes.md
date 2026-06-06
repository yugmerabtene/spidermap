# Scan Types

SpiderMap supports 17 scan types covering TCP, UDP, SCTP, ICMP, and ARP protocols. This page documents each scan type in detail.

## Table of Contents

- [Overview](#overview)
- [TCP Scans](#tcp-scans)
  - [TCP SYN Scan](#tcp-syn-scan--ss)
  - [TCP Connect Scan](#tcp-connect-scan--st)
  - [TCP ACK Scan](#tcp-ack-scan--sa)
  - [TCP Window Scan](#tcp-window-scan--sw)
  - [TCP FIN Scan](#tcp-fin-scan--sf)
  - [TCP NULL Scan](#tcp-null-scan--sn)
  - [TCP XMAS Scan](#tcp-xmas-scan--sx)
  - [Maimon Scan](#maimon-scan--sm)
- [UDP Scan](#udp-scan--su)
- [SCTP Scans](#sctp-scans)
  - [SCTP INIT Scan](#sctp-init-scan--sy)
  - [SCTP COOKIE-ECHO Scan](#sctp-cookie-echo-scan--sz)
- [ICMP Scans](#icmp-scans)
  - [ICMP Echo](#icmp-echo--pe)
  - [ICMP Timestamp](#icmp-timestamp--pp)
  - [ICMP Netmask](#icmp-netmask--pm)
- [ARP Scan](#arp-scan--pr)
- [Idle Scan](#idle-scan--si)
- [IP Protocol Scan](#ip-protocol-scan--so)
- [Comparison Table](#comparison-table)

## Overview

| Flag | Scan Type | Protocol | Requires Root | Stealth | Speed |
|------|-----------|----------|:---:|:---:|:---:|
| `-sS` | SYN | TCP | Yes | High | Fast |
| `-sT` | Connect | TCP | No | Low | Medium |
| `-sA` | ACK | TCP | Yes | Medium | Fast |
| `-sW` | Window | TCP | Yes | Medium | Fast |
| `-sF` | FIN | TCP | Yes | High | Fast |
| `-sN` | NULL | TCP | Yes | High | Fast |
| `-sX` | XMAS | TCP | Yes | High | Fast |
| `-sM` | Maimon | TCP | Yes | High | Fast |
| `-sU` | UDP | UDP | Yes | Medium | Slow |
| `-sY` | SCTP INIT | SCTP | Yes | Medium | Fast |
| `-sZ` | SCTP COOKIE | SCTP | Yes | High | Fast |
| `-PE` | ICMP Echo | ICMP | Yes | Low | Fast |
| `-PP` | ICMP Timestamp | ICMP | Yes | Medium | Fast |
| `-PM` | ICMP Netmask | ICMP | Yes | Medium | Fast |
| `-PR` | ARP | ARP | Yes | Low | Fast |
| `-sI` | Idle | TCP | Yes | Very High | Slow |
| `-sO` | IP Protocol | IP | Yes | Medium | Medium |

## TCP Scans

### TCP SYN Scan (`-sS`)

The default and most popular scan type. Also known as "half-open" scanning.

**How it works**:
1. SpiderMap sends a TCP SYN packet to the target port
2. If the port is **open**: target responds with SYN/ACK; SpiderMap sends RST to close
3. If the port is **closed**: target responds with RST
4. If no response or ICMP unreachable: port is **filtered**

**Advantages**:
- Fast: never completes the TCP handshake
- Stealthy: application never receives the connection
- Works on any TCP port

**Limitations**:
- Requires root privileges (raw sockets)
- Some modern firewalls detect SYN scans

```bash
spidermap -sS 192.168.1.1
spidermap -sS -p 22,80,443 192.168.1.0/24
```

### TCP Connect Scan (`-sT`)

Uses the operating system's `connect()` syscall to establish full TCP connections.

**How it works**:
1. SpiderMap calls `connect()` to the target port
2. If `connect()` succeeds: port is **open**
3. If `connect()` fails with ECONNREFUSED: port is **closed**
4. If `connect()` times out: port is **filtered**

**Advantages**:
- No root privileges required
- Works through any TCP stack
- Reliable results

**Limitations**:
- Slower than SYN scan (full handshake overhead)
- Easily logged by target applications
- Uses more system resources (file descriptors)

```bash
spidermap -sT 192.168.1.1
spidermap -sT -p 1-1024 192.168.1.1
```

### TCP ACK Scan (`-sA`)

Sends TCP ACK packets to probe firewall rulesets. This scan cannot determine open/closed ports but reveals firewall filtering.

**How it works**:
1. SpiderMap sends a TCP ACK packet to the target port
2. If a **RST** is received: port is **unfiltered** (reachable through firewall)
3. If no response or ICMP error: port is **filtered** (blocked by firewall)

**Use cases**:
- Mapping firewall rules
- Identifying stateful vs stateless firewalls
- Discovering filtered ports

**Limitations**:
- Cannot determine open vs closed ports
- Only reveals filtered vs unfiltered

```bash
spidermap -sA 192.168.1.0/24
```

### TCP Window Scan (`-sW`)

An extension of ACK scan that examines the TCP window field of RST responses to differentiate open from closed ports on certain systems.

**How it works**:
1. Same as ACK scan (sends ACK packets)
2. Examines the TCP window field in RST responses
3. If window size is **non-zero**: port may be **open**
4. If window size is **zero**: port is **closed**

**Advantages**:
- Can distinguish open from closed on some systems
- Same stealth level as ACK scan

**Limitations**:
- Not reliable on all operating systems
- Some systems use zero window for both open and closed

```bash
spidermap -sW 192.168.1.1
```

### TCP FIN Scan (`-sF`)

Sends TCP packets with only the FIN flag set. Exploits the fact that closed ports respond with RST while open ports silently ignore the packet.

**How it works**:
1. SpiderMap sends a FIN packet to the target port
2. If a **RST** is received: port is **closed**
3. If no response: port is **open|filtered**
4. If ICMP unreachable (type 3, code 13): port is **filtered**

**Advantages**:
- May bypass stateless firewalls that only check for SYN packets
- Very stealthy

**Limitations**:
- Cannot distinguish open from filtered (both show no response)
- Windows systems respond with RST for all ports (not useful)
- Requires RFC-compliant TCP stack on target

```bash
spidermap -sF 192.168.1.1
```

### TCP NULL Scan (`-sN`)

Sends TCP packets with no flags set at all.

**How it works**:
1. SpiderMap sends a packet with zero TCP flags
2. If a **RST** is received: port is **closed**
3. If no response: port is **open|filtered**

**Same behavior as FIN scan** but uses no flags instead of FIN.

**Advantages**:
- May bypass simple packet filters
- Very unusual traffic pattern

**Limitations**:
- Same as FIN scan: cannot distinguish open from filtered
- Windows systems not RFC-compliant for this scan

```bash
spidermap -sN 192.168.1.1
```

### TCP XMAS Scan (`-sX`)

Sends TCP packets with FIN, PSH, and URG flags set (the packet is "lit up like a Christmas tree").

**How it works**:
1. SpiderMap sends a packet with FIN+PSH+URG flags
2. If a **RST** is received: port is **closed**
3. If no response: port is **open|filtered**

**Same behavior as FIN and NULL scans** but with a different flag combination.

**Advantages**:
- May bypass different firewall rules than FIN/NULL
- Unusual traffic pattern

**Limitations**:
- Same ambiguity as FIN/NULL scans
- Windows systems not RFC-compliant

```bash
spidermap -sX 192.168.1.1
```

### Maimon Scan (`-sM`)

Named after its discoverer, Uriel Maimon. Sends FIN+ACK packets.

**How it works**:
1. SpiderMap sends a FIN+ACK packet to the target port
2. If a **RST** is received: port is **closed**
3. If no response: port is **open|filtered**

**Advantages**:
- Combines properties of FIN and ACK scans
- May bypass certain firewall configurations

**Limitations**:
- Same ambiguity as other stealth scans

```bash
spidermap -sM 192.168.1.1
```

## UDP Scan

### UDP Scan (`-sU`)

Sends UDP probes to detect open UDP ports.

**How it works**:
1. SpiderMap sends a UDP packet to the target port
2. If a **UDP response** is received: port is **open**
3. If an **ICMP Port Unreachable** (type 3, code 3) is received: port is **closed**
4. If an **ICMP Unreachable** (other codes): port is **filtered**
5. If no response after retries: port is **open|filtered**

**Advantages**:
- Only method to discover UDP services
- Essential for comprehensive network audit

**Limitations**:
- Much slower than TCP scanning
- Many services don't respond to empty probes
- ICMP rate limiting can cause false positives
- Requires protocol-specific probes for best results

```bash
# Common UDP ports
spidermap -sU -p 53,67,68,69,123,161,162,500,514,1194 192.168.1.1

# Top 100 UDP ports
spidermap -sU --top-ports 100 192.168.1.1
```

## SCTP Scans

### SCTP INIT Scan (`-sY`)

Half-open scan for SCTP (Stream Control Transmission Protocol) ports.

**How it works**:
1. SpiderMap sends an SCTP INIT chunk to the target port
2. If an **INIT-ACK** is received: port is **open**
3. If an **ABORT** is received: port is **closed**
4. If no response: port is **filtered**

**Use cases**:
- Scanning SS7/SIGTRAN networks
- Telecom infrastructure assessment
- SCTP-based services

```bash
spidermap -sY -p 2905,2944,2945,3863,3864 192.168.1.1
```

### SCTP COOKIE-ECHO Scan (`-sZ`)

Stealth SCTP scan using COOKIE-ECHO chunks.

**How it works**:
1. SpiderMap sends an SCTP COOKIE-ECHO chunk to the target port
2. If a **COOKIE-ACK** is received: port is **open**
3. If an **ABORT** is received: port is **closed**
4. If no response: port is **filtered**

**Advantages**:
- More stealthy than INIT scan
- Less likely to be logged

```bash
spidermap -sZ -p 2905,2944,2945 192.168.1.1
```

## ICMP Scans

### ICMP Echo (`-PE`)

Standard ping sweep for host discovery.

**How it works**:
1. SpiderMap sends an ICMP Echo Request (type 8)
2. If an **Echo Reply** (type 0) is received: host is **up**
3. If no response: host is **down** or blocking ICMP

```bash
spidermap -PE 192.168.1.0/24
```

### ICMP Timestamp (`-PP`)

Sends ICMP Timestamp Requests to discover hosts.

**How it works**:
1. SpiderMap sends an ICMP Timestamp Request (type 13)
2. If a **Timestamp Reply** (type 14) is received: host is **up**
3. Additionally provides the target's current time

**Advantages**:
- Some hosts respond to timestamp requests but block echo requests
- Reveals time synchronization information

```bash
spidermap -PP 192.168.1.0/24
```

### ICMP Netmask (`-PM`)

Sends ICMP Address Mask Requests.

**How it works**:
1. SpiderMap sends an ICMP Netmask Request (type 17)
2. If a **Netmask Reply** (type 18) is received: host is **up**
3. Additionally reveals the subnet mask

**Advantages**:
- Reveals network configuration
- Some hosts respond when echo is blocked

**Limitations**:
- Most modern systems don't respond to netmask requests
- Primarily useful for older or embedded systems

```bash
spidermap -PM 192.168.1.0/24
```

## ARP Scan

### ARP Scan (`-PR`)

Discovers hosts on the local network using ARP.

**How it works**:
1. SpiderMap sends ARP Request packets (Who-has <IP>?)
2. If an **ARP Reply** is received: host is **up**
3. The reply includes the host's MAC address

**Advantages**:
- Most reliable method for local network discovery
- Cannot be blocked by host-based firewalls
- Reveals MAC addresses (vendor identification)
- Faster than IP-based discovery on LANs

**Limitations**:
- Only works on local network segments (not routable)
- Requires raw socket access

```bash
spidermap -PR 192.168.1.0/24
```

## Idle Scan

### Idle Scan (`-sI`)

Also known as zombie scan. Uses a third-party "zombie" host to scan the target, providing complete source anonymity.

**How it works**:
1. SpiderMap probes the zombie host to get its current IP ID
2. SpiderMap sends a SYN packet to the target with the zombie's IP as source
3. If target port is **open**: target sends SYN/ACK to zombie; zombie responds with RST (incrementing IP ID)
4. If target port is **closed**: target sends RST to zombie (no IP ID change)
5. SpiderMap probes zombie again to check IP ID change

**IP ID Analysis**:
- IP ID increased by 1: port is **closed** (zombie sent one RST)
- IP ID increased by 2: port is **open** (target sent SYN/ACK, zombie sent RST)
- IP ID unchanged: port is **filtered**

**Requirements**:
- Zombie host must have predictable (incremental) IP IDs
- Zombie host must be idle (no other traffic)

**Advantages**:
- Complete anonymity: target never sees your IP
- Can bypass IP-based access controls

**Limitations**:
- Very slow (3 packets per port)
- Requires a suitable zombie host
- Many modern systems randomize IP IDs

```bash
spidermap -sI zombie.example.com -p 22,80,443 target.example.com
```

## IP Protocol Scan

### IP Protocol Scan (`-sO`)

Determines which IP protocols (TCP, UDP, ICMP, etc.) are supported by the target.

**How it works**:
1. SpiderMap sends IP packets with different protocol numbers
2. If an **ICMP Protocol Unreachable** (type 3, code 2) is received: protocol is **not supported**
3. If a protocol response or no error: protocol is **supported**

**Protocols tested**: TCP (6), UDP (17), ICMP (1), IGMP (2), GRE (47), ESP (50), AH (51), SCTP (132), and others.

```bash
spidermap -sO 192.168.1.1
```

## Comparison Table

| Scan Type | Open Port | Closed Port | Filtered Port | Root | Speed | Stealth |
|-----------|-----------|-------------|---------------|:----:|:-----:|:-------:|
| SYN (`-sS`) | SYN/ACK | RST | No response / ICMP err | Yes | Fast | High |
| Connect (`-sT`) | Connection OK | ECONNREFUSED | Timeout | No | Medium | Low |
| ACK (`-sA`) | N/A | N/A | RST=unfiltered, no resp=filtered | Yes | Fast | Medium |
| Window (`-sW`) | RST (non-zero window) | RST (zero window) | Same as ACK | Yes | Fast | Medium |
| FIN (`-sF`) | No response | RST | No response / ICMP err | Yes | Fast | High |
| NULL (`-sN`) | No response | RST | No response / ICMP err | Yes | Fast | High |
| XMAS (`-sX`) | No response | RST | No response / ICMP err | Yes | Fast | High |
| Maimon (`-sM`) | No response | RST | No response / ICMP err | Yes | Fast | High |
| UDP (`-sU`) | UDP response | ICMP port unreach | ICMP unreach / no resp | Yes | Slow | Medium |
| SCTP INIT (`-sY`) | INIT-ACK | ABORT | No response | Yes | Fast | Medium |
| SCTP COOKIE (`-sZ`) | COOKIE-ACK | ABORT | No response | Yes | Fast | High |
| ICMP Echo (`-PE`) | Echo Reply | No response | No response | Yes | Fast | Low |
| ICMP Timestamp (`-PP`) | Timestamp Reply | No response | No response | Yes | Fast | Medium |
| ICMP Netmask (`-PM`) | Netmask Reply | No response | No response | Yes | Fast | Medium |
| ARP (`-PR`) | ARP Reply | No response | N/A | Yes | Fast | Low |
| Idle (`-sI`) | IP ID +2 | IP ID +1 | IP ID unchanged | Yes | Slow | Very High |
| IP Proto (`-sO`) | Protocol response | ICMP proto unreach | ICMP unreach | Yes | Medium | Medium |

## See Also

- [Usage](Usage.md) - Command-line options for each scan type
- [Performance](Performance.md) - Performance characteristics
- [Security](Security.md) - Evasion techniques and legal considerations
- [Examples](Examples.md) - Practical scanning scenarios
