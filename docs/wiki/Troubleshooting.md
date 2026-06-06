# Troubleshooting

Common issues encountered when building and running SpiderMap, with solutions.

## Table of Contents

- [Build Issues](#build-issues)
- [Runtime Issues](#runtime-issues)
- [Scan Issues](#scan-issues)
- [Network Issues](#network-issues)
- [Output Issues](#output-issues)
- [Performance Issues](#performance-issues)
- [Platform-Specific Issues](#platform-specific-issues)
- [Debugging Tips](#debugging-tips)

## Build Issues

### CMake Not Found

```
CMake Error: CMake was not found
```

**Solution**: Install CMake.

```bash
# Ubuntu/Debian
sudo apt-get install cmake

# macOS
brew install cmake

# Fedora
sudo dnf install cmake
```

### Compiler Does Not Support C11

```
error: implicit declaration of function 'atomic_load'
error: unknown type name '_Atomic'
```

**Solution**: Use a C11-compatible compiler (GCC 7+ or Clang 5+).

```bash
# Check compiler version
gcc --version

# Install a newer compiler
sudo apt-get install gcc-12
export CC=gcc-12
```

### Missing pthread

```
undefined reference to 'pthread_create'
```

**Solution**: Ensure pthreads is available (included in most Linux distributions by default).

```bash
sudo apt-get install build-essential
```

### Missing libdl

```
undefined reference to 'dlopen'
```

**Solution**: Install the development libraries.

```bash
# Ubuntu/Debian
sudo apt-get install libc6-dev

# The -ldl flag should be linked automatically by CMake
```

### Build Fails with Warnings as Errors

```
error: unused parameter 'x' [-Werror=unused-parameter]
```

**Solution**: This should not happen with the default CMake configuration. If it does, file a bug report. As a workaround:

```bash
cmake .. -DCMAKE_C_FLAGS="-Wno-error"
```

### Shared Library Not Built

```
make: *** No rule to make target 'libspidermap.so'
```

**Solution**: Enable shared library build.

```bash
cmake .. -DSP_BUILD_SHARED=ON
```

## Runtime Issues

### Permission Denied

```
Error: permission denied
```

**Cause**: Raw socket operations require root privileges.

**Solution**:

```bash
# Run with sudo
sudo spidermap -sS 192.168.1.1

# Or use TCP Connect scan (no root needed)
spidermap -sT 192.168.1.1

# Or grant capabilities (Linux)
sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/spidermap
```

### Socket Error

```
Error: socket error
Error: bind error
```

**Cause**: Network interface issues or port conflicts.

**Solution**:

```bash
# Check network interfaces
ip addr show

# Specify interface explicitly
spidermap -sS -e eth0 192.168.1.1

# Check if WebSocket port is in use
ss -tlnp | grep 8080
```

### Interface Not Found

```
Error: network error
```

**Cause**: Specified interface does not exist.

**Solution**:

```bash
# List available interfaces
ip link show

# Use correct interface name
spidermap -sS -e wlan0 192.168.1.1
```

### Plugin Load Failure

```
Error: plugin error
```

**Cause**: Plugin shared object not found or incompatible.

**Solution**:

```bash
# Verify plugin exists
ls -la /path/to/my_plugin.so

# Check plugin directory
spidermap --plugin-dir /path/to/plugins --plugin my_plugin -sS 192.168.1.1

# Verify plugin was compiled correctly
file my_plugin.so
# Should show: ELF 64-bit LSB shared object

nm -D my_plugin.so | grep spidermap_plugin_init
# Should show the entry point symbol
```

## Scan Issues

### No Results / All Ports Filtered

**Cause**: Firewall blocking scan packets.

**Solutions**:

```bash
# Try different scan type
spidermap -sT 192.168.1.1          # Connect scan (through firewall)
spidermap -sA 192.168.1.1          # ACK scan (firewall mapping)

# Increase timeout
spidermap -sS --host-timeout 60000 192.168.1.1

# Increase retries
spidermap -sS -T2 192.168.1.1

# Try different ports
spidermap -sS -p 80,443 192.168.1.1
```

### Incomplete Results

**Cause**: Scan rate too high, packets being dropped.

**Solutions**:

```bash
# Reduce scan rate
spidermap -sS -T2 192.168.1.0/24

# Reduce parallelism
spidermap -sS --max-parallelism 50 192.168.1.0/24

# Increase timeout
spidermap -sS --host-timeout 60000 192.168.1.0/24
```

### Host Shows as Down

**Cause**: Host blocks ICMP or is behind a restrictive firewall.

**Solutions**:

```bash
# Try TCP SYN discovery
spidermap -sS -p 80,443 192.168.1.1

# Try multiple discovery methods
spidermap -PE -PP -PM 192.168.1.1

# Use ARP for local network
spidermap -PR 192.168.1.0/24

# Force scan even if host appears down (scan anyway)
spidermap -sS -Pn 192.168.1.1
```

### Service Detection Returns No Version

**Cause**: Service doesn't send a banner or uses a non-standard protocol.

**Solutions**:

```bash
# Increase version intensity
spidermap -sS -sV --version-intensity 9 192.168.1.1

# Increase timeout
spidermap -sS -sV --host-timeout 60000 192.168.1.1

# Check if port is actually open
spidermap -sS -p <port> 192.168.1.1
```

### UDP Scan Very Slow

**Cause**: UDP is inherently slow due to protocol behavior.

**Solutions**:

```bash
# Scan fewer ports
spidermap -sU -p 53,67,123,161,500 192.168.1.0/24

# Increase parallelism
spidermap -sU --max-parallelism 100 192.168.1.0/24

# Accept that UDP is slow (use -T4 cautiously)
spidermap -sU -T4 --top-ports 20 192.168.1.0/24
```

## Network Issues

### Packets Not Sent

**Cause**: Routing issues or interface misconfiguration.

**Solutions**:

```bash
# Check routing table
ip route show

# Verify interface has an IP address
ip addr show eth0

# Check if target is reachable
ping -c 1 192.168.1.1

# Specify interface and source
spidermap -sS -e eth0 -S 192.168.1.100 192.168.1.0/24
```

### DNS Resolution Failure

```
Error: DNS error
```

**Cause**: Cannot resolve hostname target.

**Solutions**:

```bash
# Check DNS configuration
cat /etc/resolv.conf

# Test DNS resolution
nslookup target.example.com

# Use IP address instead
spidermap -sS 93.184.216.34
```

### Connection Refused for Connect Scan

**Cause**: Target is blocking connections or port is closed.

**Solutions**:

```bash
# Verify with raw scan (if root available)
sudo spidermap -sS -p <port> 192.168.1.1

# Check if firewall is blocking
spidermap -sA 192.168.1.1
```

## Output Issues

### Cannot Write Output File

```
Error: I/O error
```

**Cause**: Permission denied or directory does not exist.

**Solutions**:

```bash
# Check directory exists
ls -la /path/to/output/

# Check write permissions
touch /path/to/output/test.json && rm /path/to/output/test.json

# Use absolute path
spidermap -sS -oJ /full/path/to/result.json 192.168.1.1
```

### Empty Output File

**Cause**: No results found or scan failed silently.

**Solutions**:

```bash
# Run with verbose output
spidermap -sS -v -oJ result.json 192.168.1.1

# Check scan completed
spidermap -sS -v 192.168.1.1

# Verify target is reachable
spidermap -PE 192.168.1.1
```

### JSON Parse Error

**Cause**: Output file was truncated (scan interrupted).

**Solutions**:

```bash
# Re-run the scan
spidermap -sS -oJ result.json 192.168.1.1

# Use NDJSON for streaming (resilient to interruption)
spidermap -sS --output-ndjson result.ndjson 192.168.1.1
```

## Performance Issues

### Scan Too Slow

**Solutions**:

```bash
# Use faster timing
spidermap -sS -T4 192.168.1.0/24

# Reduce port count
spidermap -sS -F 192.168.1.0/24

# Increase parallelism
spidermap -sS --max-parallelism 500 192.168.1.0/24

# Set minimum rate
spidermap -sS --min-rate 5000 192.168.1.0/24
```

### High Memory Usage

**Solutions**:

```bash
# Scan smaller ranges
spidermap -sS 192.168.1.0/24    # Not /16 or /8

# Use sharding for large networks
spidermap -sS --shard-index 0 --shard-total 4 10.0.0.0/16

# Reduce parallelism
spidermap -sS --max-parallelism 100 10.0.0.0/16
```

### CPU Bottleneck

**Solutions**:

```bash
# Reduce scan rate
spidermap -sS --max-rate 1000 192.168.1.0/24

# Use simpler scan type
spidermap -sS 192.168.1.0/24    # Instead of -sS -sV -O
```

## Platform-Specific Issues

### macOS: Raw Sockets Blocked

**Cause**: macOS restricts raw socket access.

**Solution**:

```bash
# Must use sudo
sudo spidermap -sS 192.168.1.1

# Or use TCP Connect scan
spidermap -sT 192.168.1.1
```

### macOS: Interface Name Issues

**Cause**: macOS uses different interface names.

**Solution**:

```bash
# List interfaces
networksetup -listallhardwareports

# Use correct name (e.g., en0)
spidermap -sS -e en0 192.168.1.1
```

### WSL: Network Access Issues

**Cause**: WSL2 uses a virtual network adapter.

**Solutions**:

```bash
# Use --net=host with Docker
docker run --rm --net=host spidermap -sS 192.168.1.1

# For WSL2, use the Windows host IP
spidermap -sS $(cat /etc/resolv.conf | grep nameserver | awk '{print $2}')
```

### Docker: Cannot Access Host Network

**Cause**: Docker container is isolated from host network.

**Solution**:

```bash
# Use host networking
docker run --rm --net=host spidermap -sS 192.168.1.1
```

## Debugging Tips

### Enable Verbose Output

```bash
# Verbose mode
spidermap -sS -v 192.168.1.1

# Debug mode
spidermap -sS -d 192.168.1.1

# Trace packets
spidermap -sS --packet-trace 192.168.1.1
```

### Log to File

```bash
spidermap -sS --log-file scan.log --log-level debug 192.168.1.1
```

### Memory Leak Detection

```bash
valgrind --leak-check=full --show-leak-kinds=all \
  spidermap -sT 127.0.0.1 -p 80
```

### Network Packet Capture

```bash
# Capture packets while scanning (in another terminal)
tcpdump -i eth0 -w scan_capture.pcap host 192.168.1.1

# Then analyze with Wireshark
wireshark scan_capture.pcap
```

### Check System Limits

```bash
# File descriptor limit
ulimit -n

# Increase if needed
ulimit -n 65535

# Network buffer sizes
sysctl net.core.rmem_max
sysctl net.core.wmem_max

# Increase if needed
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216
```

### Test with Localhost

```bash
# Quick sanity check
spidermap -sT 127.0.0.1 -p 22,80,443

# With service detection
spidermap -sT -sV 127.0.0.1 -p 22,80,443
```

## Getting Help

If the issue is not covered here:

1. Check the [GitHub Issues](https://github.com/yugmerabtene/spidermap/issues) for known problems
2. Run with debug output: `spidermap -sS -d 192.168.1.1`
3. Include the output of `spidermap --version` in bug reports
4. Provide the target OS, compiler version, and network configuration

## See Also

- [Installation](Installation.md) - Build and install troubleshooting
- [Performance](Performance.md) - Performance tuning
- [Security](Security.md) - Permission and access issues
