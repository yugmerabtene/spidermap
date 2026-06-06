# Security

Important security considerations, legal warnings, and best practices for using SpiderMap.

## Table of Contents

- [Legal Warning](#legal-warning)
- [Authorization](#authorization)
- [Best Practices](#best-practices)
- [Evasion Techniques](#evasion-techniques)
- [Detection Avoidance](#detection-avoidance)
- [Secure Configuration](#secure-configuration)
- [Responsible Disclosure](#responsible-disclosure)
- [Network Impact](#network-impact)

## Legal Warning

**WARNING: Scanning networks without authorization is illegal in most jurisdictions.**

Unauthorized network scanning may violate:

- Computer Fraud and Abuse Act (CFAA) - United States
- Computer Misuse Act - United Kingdom
- EU Directive on Attacks against Information Systems
- Various national and local laws worldwide

**Consequences of unauthorized scanning may include:**
- Criminal prosecution
- Civil lawsuits
- Fines and imprisonment
- Network access revocation

**Only scan networks that you:**
- Own or operate
- Have explicit written authorization to test
- Are contracted to assess under a valid penetration testing agreement

## Authorization

### Before Scanning

1. **Obtain written permission** from the network owner
2. **Define scope**: Specify exact IP ranges, ports, and time windows
3. **Document everything**: Keep records of authorization, scope, and results
4. **Emergency contacts**: Establish contact information for incident response
5. **Rules of engagement**: Define what is and isn't allowed

### Authorization Template

```
PENETRATION TESTING AUTHORIZATION

Authorized Party: [Client Name]
Tester: [Your Name/Organization]
Scope: [IP ranges, domains]
Time Window: [Start date/time - End date/time]
Allowed Techniques: [Port scanning, service detection, etc.]
Prohibited: [DoS, exploitation, social engineering, etc.]
Emergency Contact: [Phone/Email]

Signature: _______________ Date: ___________
```

## Best Practices

### 1. Rate Limiting

Always use appropriate timing to avoid disrupting network services:

```bash
# Production networks - use polite timing
spidermap -sS -T2 192.168.1.0/24

# Critical infrastructure - use very slow timing
spidermap -sS -T1 --scan-delay 2000 192.168.1.0/24
```

### 2. Scope Limitation

Only scan what is necessary:

```bash
# Scan specific ports instead of all
spidermap -sS -p 22,80,443 192.168.1.0/24

# Exclude sensitive hosts
spidermap -sS --exclude 192.168.1.1,192.168.1.254 192.168.1.0/24
```

### 3. Logging

Keep detailed logs of all scanning activity:

```bash
# Log all output
spidermap -sS -sV -oA scan_log --log-file scan.log \
  --log-level info 192.168.1.0/24
```

### 4. Minimal Intrusiveness

Start with the least intrusive scan type:

1. **Host discovery** (`-PE`, `-PR`) - least intrusive
2. **SYN scan** (`-sS`) - moderate
3. **Connect scan** (`-sT`) - more intrusive (logged by applications)
4. **Service detection** (`-sV`) - involves actual connections
5. **Vulnerability checks** (`--vuln-check`) - most intrusive

### 5. Timing Awareness

Avoid scanning during business hours for production networks:

```bash
# Schedule scans during maintenance windows
# Use -T2 or slower for production environments
spidermap -sS -T2 --host-timeout 60000 192.168.1.0/24
```

## Evasion Techniques

SpiderMap includes features for IDS/IPS evasion during authorized penetration testing.

### Packet Fragmentation

Splits packets into small fragments to evade simple packet filters:

```bash
# Standard fragmentation (8-byte MTU)
spidermap -sS -f 192.168.1.1

# Custom MTU
spidermap -sS --mtu 24 192.168.1.1
```

How it works:
- IP packets are split into fragments
- The TCP/UDP header spans multiple fragments
- Simple firewalls that inspect only the first fragment may miss the scan

### Decoy Addresses

Sends packets from multiple source IPs to obscure the real scanner:

```bash
# Use decoys (ME represents your real IP)
spidermap -sS -D 10.0.0.1,10.0.0.2,ME,10.0.0.3 192.168.1.1

# Random decoys
spidermap -sS -D RND:10 192.168.1.1
```

How it works:
- Packets appear to come from multiple sources
- The target cannot easily determine the real scanner IP
- Decoy IPs should be reachable and not cause harm

### Source IP Spoofing

Changes the source IP address in sent packets:

```bash
spidermap -sS -S 10.0.0.100 192.168.1.1
```

**Note**: Spoofed scans cannot receive responses directly. Use with idle scan for full anonymity.

### Timing Manipulation

Controls scan speed to evade rate-based detection:

```bash
# Very slow scan
spidermap -sS -T0 192.168.1.1

# Custom delay between probes
spidermap -sS --scan-delay 5000 192.168.1.1

# Random delay range
spidermap -sS --scan-delay 1000 --max-scan-delay 10000 192.168.1.1
```

### Randomization

Randomizes scan patterns to avoid sequential detection:

```bash
# Randomize host order
spidermap -sS --randomize-hosts 192.168.1.0/24

# Randomize port order
spidermap -sS --randomize-ports 192.168.1.1

# Both
spidermap -sS --randomize-hosts --randomize-ports 192.168.1.0/24
```

### Stealth Scan Types

Use scan types that are less likely to be detected:

```bash
# FIN scan - may bypass stateless firewalls
spidermap -sF -T1 192.168.1.1

# NULL scan - no TCP flags
spidermap -sN -T1 192.168.1.1

# XMAS scan - unusual flag combination
spidermap -sX -T1 192.168.1.1

# Idle scan - complete anonymity
spidermap -sI zombie.example.com 192.168.1.1
```

## Detection Avoidance

### Combined Evasion Strategy

```bash
spidermap -sF \
  -T1 \
  --scan-delay 2000 \
  --randomize-hosts \
  --randomize-ports \
  -D 10.0.0.1,10.0.0.2,ME,10.0.0.3 \
  -f \
  192.168.1.0/24
```

This combines:
- FIN scan (stealthy flag)
- Sneaky timing (slow)
- Long delay between probes
- Randomized order
- Decoy addresses
- Packet fragmentation

### IDS Signature Avoidance

| Technique | Effectiveness | Notes |
|-----------|:---:|-------|
| Slow timing (T0/T1) | High | Defeats rate-based detection |
| FIN/NULL/XMAS scans | Medium | Defeats SYN-only detection |
| Fragmentation | Medium | Defeats simple packet inspection |
| Decoys | Medium | Obscures source identification |
| Randomization | High | Defeats pattern-based detection |
| Idle scan | Very High | Complete source anonymity |

### Limitations

- Modern IDS/IPS systems use behavioral analysis, not just signatures
- Stateful firewalls track connections regardless of scan type
- Network monitoring tools can detect anomalies in traffic patterns
- Evasion techniques slow down scanning significantly
- Some techniques (spoofing) prevent receiving responses

## Secure Configuration

### Running SpiderMap Securely

1. **Run as non-root when possible**: Use TCP Connect scan (`-sT`) which doesn't require root
2. **Limit network access**: Run from isolated testing environments
3. **Protect output files**: Scan results contain sensitive information
4. **Encrypt results**: Use encrypted storage for scan output
5. **Clean up**: Remove scan results when no longer needed

### File Permissions

```bash
# Restrict output file permissions
umask 077
spidermap -sS -oJ results.json 192.168.1.0/24

# Results are only readable by the owner
ls -la results.json
# -rw------- 1 user user 12345 Jun  6 12:00 results.json
```

### Isolated Testing Environment

```bash
# Run in a Docker container with limited network access
docker run --rm \
  --network=none \
  -v $(pwd)/results:/results \
  spidermap -sT -oJ /results/scan.json target.example.com
```

## Responsible Disclosure

When vulnerabilities are discovered during authorized scanning:

1. **Document findings**: Record all details with evidence
2. **Notify the owner**: Report through the agreed-upon channel
3. **Provide details**: Include reproduction steps and impact assessment
4. **Allow remediation time**: Give reasonable time before public disclosure
5. **Do not exploit**: Do not use discovered vulnerabilities beyond scope
6. **Follow up**: Verify fixes have been applied

### Severity Classification

| Severity | Response Time | Examples |
|----------|--------------|---------|
| Critical | Immediate | Remote code execution, authentication bypass |
| High | 24-48 hours | SQL injection, privilege escalation |
| Medium | 1-2 weeks | Information disclosure, CSRF |
| Low | 30 days | Missing headers, verbose errors |
| Info | Next report | Software versions, configuration notes |

## Network Impact

### Potential Disruption

Scanning can impact network performance and target systems:

| Scan Type | Impact Level | Risk |
|-----------|:---:|------|
| ARP discovery | Low | Minimal network traffic |
| ICMP ping | Low | Some systems may log |
| SYN scan | Medium | Stateful firewalls track half-open connections |
| Connect scan | High | Full connections logged by applications |
| UDP scan | Medium-High | Some services may be disrupted by probes |
| Service detection | High | Active connections to services |
| Vulnerability checks | Very High | May trigger security controls |

### Mitigation

```bash
# Reduce impact with slower timing
spidermap -sS -T2 192.168.1.0/24

# Limit parallelism
spidermap -sS --max-parallelism 10 192.168.1.0/24

# Set host timeout to avoid long hangs
spidermap -sS --host-timeout 30000 192.168.1.0/24

# Exclude critical hosts
spidermap -sS --excludefile critical_hosts.txt 192.168.1.0/24
```

## See Also

- [Usage](Usage.md) - Evasion command-line options
- [Scan Types](ScanTypes.md) - Stealth scan type details
- [Performance](Performance.md) - Rate limiting and timing
- [Examples](Examples.md) - Stealth scanning examples
