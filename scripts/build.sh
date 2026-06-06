#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${PROJECT_DIR}/build"
BUILD_TYPE="${BUILD_TYPE:-Release}"
INSTALL_PREFIX="${INSTALL_PREFIX:-/usr/local}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
RUN_TESTS="${RUN_TESTS:-yes}"
DO_INSTALL="${DO_INSTALL:-no}"
CC="${CC:-gcc}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --debug           Build in Debug mode (default: Release)
  --release         Build in Release mode
  --cc <compiler>   C compiler to use (default: gcc)
  --jobs <n>        Parallel build jobs (default: nproc)
  --install         Install after build
  --prefix <path>   Install prefix (default: /usr/local)
  --no-test         Skip running tests
  --clean           Clean build directory first
  -h, --help        Show this help
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug)    BUILD_TYPE="Debug"; shift ;;
        --release)  BUILD_TYPE="Release"; shift ;;
        --cc)       CC="$2"; shift 2 ;;
        --jobs)     JOBS="$2"; shift 2 ;;
        --install)  DO_INSTALL="yes"; shift ;;
        --prefix)   INSTALL_PREFIX="$2"; shift 2 ;;
        --no-test)  RUN_TESTS="no"; shift ;;
        --clean)    rm -rf "$BUILD_DIR"; shift ;;
        -h|--help)  usage ;;
        *)          echo "Unknown option: $1"; usage ;;
    esac
done

echo "============================================================"
echo " SpiderMap Build"
echo " Build type:  ${BUILD_TYPE}"
echo " Compiler:    ${CC}"
echo " Jobs:        ${JOBS}"
echo " Install:     ${DO_INSTALL} (${INSTALL_PREFIX})"
echo "============================================================"

cmake_args=(
    -B "$BUILD_DIR"
    -S "$PROJECT_DIR"
    -DCMAKE_BUILD_TYPE="${BUILD_TYPE}"
    -DCMAKE_C_COMPILER="${CC}"
    -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}"
    -DSP_ENABLE_TESTS=ON
)

echo ""
echo "[1/4] Configuring..."
cmake "${cmake_args[@]}"

echo ""
echo "[2/4] Building..."
cmake --build "$BUILD_DIR" -j "$JOBS"

if [ "$RUN_TESTS" = "yes" ]; then
    echo ""
    echo "[3/4] Running tests..."
    (cd "$BUILD_DIR" && ctest --output-on-failure --timeout 60)
else
    echo ""
    echo "[3/4] Tests skipped."
fi

if [ "$DO_INSTALL" = "yes" ]; then
    echo ""
    echo "[4/4] Installing to ${INSTALL_PREFIX}..."
    cmake --install "$BUILD_DIR"
else
    echo ""
    echo "[4/4] Install skipped."
fi

echo ""
echo "Build complete. Binary: ${BUILD_DIR}/spidermap"
