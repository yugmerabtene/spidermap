# Installation

This guide covers building and installing SpiderMap on all supported platforms.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Linux](#linux)
- [macOS](#macos)
- [Windows (WSL)](#windows-wsl)
- [Docker](#docker)
- [Building from Source](#building-from-source)
- [CMake Options](#cmake-options)
- [Verifying Installation](#verifying-installation)

## Prerequisites

SpiderMap has minimal build requirements:

| Requirement | Version | Notes |
|-------------|---------|-------|
| C Compiler | GCC 7+ or Clang 5+ | Must support C11 |
| CMake | 3.16+ | Build system |
| Make / Ninja | Any | Build backend |
| pthreads | System | Threading support |
| libdl | System | Dynamic plugin loading |

No external libraries are required. SpiderMap is a zero-dependency project.

## Linux

### Ubuntu / Debian

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake gcc make git

git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
sudo make install
```

### Fedora / RHEL

```bash
sudo dnf install -y gcc gcc-c++ cmake make git

git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
sudo make install
```

### Arch Linux

```bash
sudo pacman -S gcc cmake make git

git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
sudo make install
```

### Optional: Valgrind for Testing

```bash
sudo apt-get install valgrind
```

## macOS

### Using Homebrew

```bash
brew install cmake gcc git

git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(sysctl -n hw.ncpu)
sudo make install
```

### Notes for macOS

- Raw socket operations require root privileges on macOS
- Use `sudo` when running scans that require raw packets:
  ```bash
  sudo spidermap -sS 192.168.1.0/24
  ```
- TCP Connect scan (`-sT`) works without root

## Windows (WSL)

SpiderMap runs on Windows through the Windows Subsystem for Linux (WSL2).

```powershell
# Enable WSL (PowerShell as Administrator)
wsl --install

# In WSL terminal
sudo apt-get update
sudo apt-get install -y build-essential cmake gcc make git

git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
sudo make install
```

## Docker

### Build the Image

```bash
git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap
docker build -f docker/Dockerfile.build -t spidermap .
```

### Run a Scan

```bash
docker run --rm --net=host spidermap -sS 192.168.1.0/24
```

The `--net=host` flag is required for raw socket access.

### Docker for Testing

The default Docker image runs the test suite:

```bash
docker run --rm spidermap
```

### Custom Dockerfile

```dockerfile
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y \
    build-essential cmake gcc make git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . /build/

RUN mkdir build && cd build && \
    cmake .. -DCMAKE_BUILD_TYPE=Release && \
    make -j$(nproc) && \
    make install

ENTRYPOINT ["spidermap"]
```

## Building from Source

### Step-by-Step

```bash
# 1. Clone the repository
git clone https://github.com/yugmerabtene/spidermap.git
cd spidermap

# 2. Create build directory
mkdir build && cd build

# 3. Configure
cmake .. -DCMAKE_BUILD_TYPE=Release

# 4. Build
make -j$(nproc)

# 5. (Optional) Run tests
ctest --output-on-failure

# 6. (Optional) Install system-wide
sudo make install
```

### Using the Build Script

```bash
# Release build with tests
./scripts/build.sh

# Debug build
./scripts/build.sh --debug

# Clean build and install
./scripts/build.sh --clean --install --prefix /usr/local

# Custom compiler
./scripts/build.sh --cc clang
```

### Build Script Options

| Option | Description |
|--------|-------------|
| `--debug` | Build in Debug mode |
| `--release` | Build in Release mode (default) |
| `--cc <compiler>` | Specify C compiler |
| `--jobs <n>` | Parallel build jobs |
| `--install` | Install after build |
| `--prefix <path>` | Install prefix (default: /usr/local) |
| `--no-test` | Skip running tests |
| `--clean` | Clean build directory first |

## CMake Options

| Option | Default | Description |
|--------|---------|-------------|
| `SP_ENABLE_TESTS` | ON | Build test suite |
| `SP_ENABLE_PLUGINS` | ON | Enable plugin system |
| `SP_ENABLE_WEBSOCKET` | ON | Enable WebSocket push |
| `SP_BUILD_SHARED` | ON | Build shared library (libspidermap.so) |
| `SP_BUILD_STATIC` | ON | Build static library (libspidermap.a) |
| `CMAKE_BUILD_TYPE` | Release | Build type (Debug, Release, RelWithDebInfo) |

### Example: Minimal Build

```bash
cmake .. \
  -DCMAKE_BUILD_TYPE=Release \
  -DSP_ENABLE_TESTS=OFF \
  -DSP_ENABLE_WEBSOCKET=OFF \
  -DSP_BUILD_STATIC=OFF
```

### Example: Debug Build with All Features

```bash
cmake .. \
  -DCMAKE_BUILD_TYPE=Debug \
  -DSP_ENABLE_TESTS=ON \
  -DSP_ENABLE_PLUGINS=ON \
  -DSP_ENABLE_WEBSOCKET=ON
```

## Verifying Installation

### Check Binary

```bash
spidermap --version
# Expected output: SpiderMap v1.0.0
```

### Check Library

```bash
ldconfig -p | grep spidermap
# Expected: libspidermap.so (shared library)
```

### Quick Scan Test

```bash
# TCP Connect scan (no root required)
spidermap -sT 127.0.0.1 -p 22,80,443

# SYN scan (requires root)
sudo spidermap -sS 127.0.0.1 -p 22,80,443
```

### Run Test Suite

```bash
cd build
ctest --output-on-failure
```

### Memory Leak Check

```bash
valgrind --leak-check=full ./spidermap -sT 127.0.0.1 -p 80
```

## Installed Files

| Path | Description |
|------|-------------|
| `/usr/local/bin/spidermap` | Main executable |
| `/usr/local/lib/libspidermap.so` | Shared library |
| `/usr/local/lib/libspidermap.a` | Static library |
| `/usr/local/include/spidermap/` | Public header files |

## Next Steps

- Read the [Usage Guide](Usage.md) to learn command-line options
- Try the [Examples](Examples.md) for common scanning scenarios
- See the [Architecture](Architecture.md) page for internal design details
