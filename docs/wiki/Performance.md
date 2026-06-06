# Performance Tuning

Guide to optimizing SpiderMap scan performance through timing configuration, rate limiting, and system tuning.

## Table of Contents

- [Timing Templates](#timing-templates)
- [Rate Limiting](#rate-limiting)
- [Congestion Control](#congestion-control)
- [Parallelism](#parallelism)
- [Benchmarks](#benchmarks)
- [Memory Usage](#memory-usage)
- [System Tuning](#system-tuning)
- [Network Considerations](#network-considerations)
- [Optimization Tips](#optimization-tips)

## Timing Templates

SpiderMap provides six timing templates (T0-T5) that control overall scan speed.

| Template | Flag | Packets/sec | Probe Delay | Use Case |
|----------|------|-------------|-------------|----------|
| T0 Paranoid | `-T0` | ~10 | 5 min | IDS evasion, extremely stealthy |
| T1 Sneaky | `-T1` | ~100 | 15 sec | IDS evasion, very stealthy |
| T2 Polite | `-T2` | ~500 | 400ms | Reduce network impact |
| T3 Normal | `-T3` | ~1000 | 100ms | Default balanced scan |
| T4 Aggressive | `-T4` | ~5000 | 10ms | Fast scans on reliable LANs |
| T5 Insane | `-T5` | ~10000+ | 0ms | Maximum speed, lossy |

### How Templates Work

Each template configures multiple internal parameters:

| Parameter | T0 | T1 | T2 | T3 | T4 | T5 |
|-----------|----|----|----|----|----|----|
| Initial rate (pps) | 10 | 100 | 500 | 1000 | 5000 | 10000 |
| Scan delay (ms) | 300000 | 15000 | 400 | 100 | 10 | 0 |
| Host timeout (ms) | 300000 | 300000 | 60000 | 30000 | 15000 | 7500 |
| Max parallelism | 1 | 2 | 10 | 60 | 300 | 900 |
| Min parallelism | 1 | 1 | 2 | 10 | 60 | 300 |
| Max retries | 10 | 10 | 5 | 3 | 2 | 1 |
| RTT timeout (ms) | 30000 | 15000 | 3000 | 1000 | 500 | 250 |

### Choosing a Template

- **T0/T1**: Use when scanning targets with IDS/IPS that detect rapid probing
- **T2**: Use on shared or production networks to avoid disruption
- **T3**: Default for most use cases; good balance of speed and accuracy
- **T4**: Use on reliable local networks where speed is priority
- **T5**: Use only when maximum speed is needed and some accuracy loss is acceptable

## Rate Limiting

Fine-grained rate control beyond timing templates:

```bash
# Minimum rate (floor)
spidermap --min-rate 1000 -sS 192.168.1.0/24

# Maximum rate (ceiling)
spidermap --max-rate 500 -sS 192.168.1.0/24

# Both bounds
spidermap --min-rate 500 --max-rate 2000 -sS 192.168.1.0/24
```

### Token Bucket Implementation

The rate limiter uses a token bucket algorithm:

- Tokens accumulate at `current_rate` per second
- Each packet transmission consumes one token
- If no tokens are available, the sender sleeps
- Bucket capacity prevents burst accumulation

### Adaptive Rate

The congestion control system adjusts the rate dynamically:

1. **No losses detected**: Rate increases (slow start / congestion avoidance)
2. **Packet loss detected**: Rate decreases (backoff)
3. **Rate bounded**: Stays within `min_rate` and `max_rate`

## Congestion Control

SpiderMap uses TCP-inspired congestion control with three phases:

### Slow Start

- Initial phase after scan start or after loss event
- Congestion window doubles each RTT
- Exponential growth: `cwnd += 1` per ACK

### Congestion Avoidance

- Entered when `cwnd >= ssthresh`
- Linear growth: `cwnd += 1/cwnd` per ACK
- Stable, gradual rate increase

### Recovery

- Triggered when timeouts indicate packet loss
- `ssthresh = cwnd / 2`
- `cwnd` reset to `ssthresh`
- Returns to slow start phase

### Impact on Performance

On reliable networks (low loss), the congestion window grows quickly to maximum, achieving the configured rate. On lossy networks, frequent backoffs reduce effective throughput.

## Parallelism

Controls how many probes are in-flight simultaneously:

```bash
# Minimum parallelism
spidermap --min-parallelism 100 -sS 192.168.1.0/24

# Maximum parallelism
spidermap --max-parallelism 500 -sS 192.168.1.0/24
```

### Guidelines

| Network Type | Min Parallelism | Max Parallelism |
|-------------|----------------|-----------------|
| Local LAN | 100 | 1000 |
| Corporate WAN | 30 | 300 |
| Internet | 10 | 100 |
| Unreliable/Slow | 1 | 10 |

Higher parallelism increases throughput but requires more memory for tracking in-flight probes (up to 8192 slots).

## Benchmarks

### Test Environment

| Component | Specification |
|-----------|---------------|
| CPU | Intel i7-9700K |
| RAM | 32GB |
| Network | 1GbE |
| OS | Ubuntu 24.04 |
| Compiler | GCC 13, -O3 -march=native |

### Scan Performance

| Scan Type | Targets | Ports | Duration | Packets/sec |
|-----------|---------|-------|----------|-------------|
| SYN (Fast) | /24 (256) | 1000 | 0.5s | 512,000 |
| SYN (Normal) | /24 (256) | 1000 | 2.0s | 128,000 |
| Connect | /24 (256) | 1000 | 5.0s | 51,200 |
| UDP | /24 (256) | 100 | 10.0s | 2,560 |
| SYN + Service | /24 (256) | 100 | 15.0s | 1,700 |

### Throughput by Timing Template

| Template | SYN Scan /24 1000 ports | Effective Rate |
|----------|------------------------|----------------|
| T0 | ~43 hours | ~10 pps |
| T1 | ~4.3 hours | ~100 pps |
| T2 | ~51 minutes | ~500 pps |
| T3 | ~25 minutes | ~1000 pps |
| T4 | ~5 minutes | ~5000 pps |
| T5 | ~2.5 minutes | ~10000 pps |

### Running Benchmarks

```bash
# Build with benchmarks
mkdir build && cd build
cmake .. -DSP_ENABLE_TESTS=ON -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)

# Run benchmarks
./tests/benchmark/bench_scanner

# Or use the test runner
./scripts/run_tests.sh --benchmarks
```

## Memory Usage

### By Scan Scope

| Scan Scope | Hosts | Memory Usage |
|------------|-------|-------------|
| Single host | 1 | ~5MB |
| /24 network | 256 | ~15MB |
| /16 network | 65,536 | ~45MB |
| /8 network | 16,777,216 | ~200MB |

### Memory Breakdown

| Component | Size | Notes |
|-----------|------|-------|
| Ring buffers | 2 x 512KB | Send and receive rings |
| Probe table | ~1MB | 8192 in-flight probes |
| Target set | Variable | Depends on target count |
| Results | Variable | Depends on open ports found |
| OS DB | ~256KB | Fingerprint database |
| Service DB | ~512KB | Service signatures |

### Memory Optimization

- Use `--top-ports` instead of `--all-ports` to reduce result storage
- Use `-F` (fast scan) for top 100 ports only
- Process results via callbacks instead of accumulating in memory
- For very large scans, use sharding to distribute across machines

## System Tuning

### Linux Network Stack

```bash
# Increase socket buffer sizes
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216
sudo sysctl -w net.core.rmem_default=16777216
sudo sysctl -w net.core.wmem_default=16777216

# Increase connection tracking (if applicable)
sudo sysctl -w net.netfilter.nf_conntrack_max=1048576

# Disable reverse path filtering (for spoofed sources)
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
```

### File Descriptors

For Connect scans, each connection uses a file descriptor:

```bash
# Check current limit
ulimit -n

# Increase limit
ulimit -n 65535
```

### CPU Affinity

Pin scanner threads to specific CPU cores:

```bash
# Using taskset
taskset -c 0-3 spidermap -sS -T5 192.168.1.0/24
```

## Network Considerations

### Bandwidth

| Scan Rate | Bandwidth (60-byte packets) |
|-----------|----------------------------|
| 1,000 pps | ~0.5 Mbps |
| 10,000 pps | ~5 Mbps |
| 100,000 pps | ~48 Mbps |
| 1,000,000 pps | ~480 Mbps |

### Latency Impact

High-latency targets require more in-flight probes to maintain throughput:

```
Required parallelism = rate * RTT
```

Example: To sustain 1000 pps with 100ms RTT, need at least 100 parallel probes.

### Packet Loss

Packet loss triggers congestion control backoff. On lossy networks:

- Increase timeouts: `--host-timeout 60000`
- Increase retries: configure via timing template
- Reduce rate to avoid overwhelming intermediate devices

## Optimization Tips

### For Maximum Speed

```bash
spidermap -sS -T5 --min-rate 10000 --max-parallelism 1000 \
  --randomize-hosts --randomize-ports 192.168.1.0/24
```

### For Stealth

```bash
spidermap -sS -T1 --scan-delay 2000 --randomize-hosts \
  -D 10.0.0.1,10.0.0.2,ME 192.168.1.0/24
```

### For Accuracy

```bash
spidermap -sS -sV -O -T3 --max-retries 5 \
  --host-timeout 60000 192.168.1.0/24
```

### For Large Networks

```bash
# Use sharding for distributed scanning
spidermap -sS -T4 --shard-index 0 --shard-total 4 10.0.0.0/16
spidermap -sS -T4 --shard-index 1 --shard-total 4 10.0.0.0/16
spidermap -sS -T4 --shard-index 2 --shard-total 4 10.0.0.0/16
spidermap -sS -T4 --shard-index 3 --shard-total 4 10.0.0.0/16
```

### For Service Detection

Service detection is significantly slower than port scanning. Tips:

- Use `--version-intensity` to control depth (0-9, default is moderate)
- Scan fewer ports first, then run service detection on open ports only
- Use `-T4` or `-T5` for service detection on reliable networks

## See Also

- [Usage](Usage.md) - Command-line timing options
- [Architecture](Architecture.md) - Internal congestion control and RTT estimation
- [Scan Types](ScanTypes.md) - Performance characteristics of each scan type
