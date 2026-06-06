#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${PROJECT_DIR}/build"
RUN_BENCHMARKS="${RUN_BENCHMARKS:-no}"
COVERAGE="${COVERAGE:-no}"
VERBOSE="${VERBOSE:-no}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --unit            Run unit tests only
  --integration     Run integration tests only
  --benchmarks      Run benchmarks
  --all             Run all tests and benchmarks
  --coverage        Generate coverage report (requires gcc)
  --verbose         Verbose test output
  --jobs <n>        Parallel build jobs
  -h, --help        Show this help
EOF
    exit 0
}

RUN_UNIT="yes"
RUN_INTEGRATION="yes"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --unit)        RUN_UNIT="yes"; RUN_INTEGRATION="no"; RUN_BENCHMARKS="no"; shift ;;
        --integration) RUN_UNIT="no"; RUN_INTEGRATION="yes"; RUN_BENCHMARKS="no"; shift ;;
        --benchmarks)  RUN_UNIT="no"; RUN_INTEGRATION="no"; RUN_BENCHMARKS="yes"; shift ;;
        --all)         RUN_UNIT="yes"; RUN_INTEGRATION="yes"; RUN_BENCHMARKS="yes"; shift ;;
        --coverage)    COVERAGE="yes"; shift ;;
        --verbose)     VERBOSE="yes"; shift ;;
        --jobs)        JOBS="$2"; shift 2 ;;
        -h|--help)     usage ;;
        *)             echo "Unknown option: $1"; usage ;;
    esac
done

TOTAL_PASS=0
TOTAL_FAIL=0
TOTAL_SKIP=0

run_test_group() {
    local name="$1"
    local pattern="$2"
    local dir="$3"

    echo ""
    echo "============================================================"
    echo " ${name}"
    echo "============================================================"

    local ctest_args=(--output-on-failure --timeout 120)
    if [ "$VERBOSE" = "yes" ]; then
        ctest_args+=(--verbose)
    fi
    if [ -n "$pattern" ]; then
        ctest_args+=(-R "$pattern")
    fi

    if (cd "$BUILD_DIR" && ctest "${ctest_args[@]}" 2>&1); then
        echo "  ${name}: PASSED"
    else
        echo "  ${name}: FAILED"
        TOTAL_FAIL=$((TOTAL_FAIL + 1))
        return 1
    fi
    TOTAL_PASS=$((TOTAL_PASS + 1))
}

generate_coverage() {
    echo ""
    echo "============================================================"
    echo " Coverage Report"
    echo "============================================================"

    if ! command -v lcov &>/dev/null; then
        echo "  lcov not found. Install with: apt-get install lcov"
        TOTAL_SKIP=$((TOTAL_SKIP + 1))
        return
    fi

    local cov_dir="${BUILD_DIR}/coverage"
    mkdir -p "$cov_dir"

    lcov --capture --directory "$BUILD_DIR" \
        --output-file "${cov_dir}/coverage.info" \
        --ignore-errors mismatch 2>/dev/null

    lcov --remove "${cov_dir}/coverage.info" \
        '/usr/*' '*/tests/*' \
        --output-file "${cov_dir}/coverage.info" \
        --ignore-errors unused 2>/dev/null

    lcov --list "${cov_dir}/coverage.info" 2>/dev/null || true

    if command -v genhtml &>/dev/null; then
        genhtml "${cov_dir}/coverage.info" \
            --output-directory "${cov_dir}/html" \
            --ignore-errors source 2>/dev/null || true
        echo "  HTML report: ${cov_dir}/html/index.html"
    fi

    echo "  Coverage generated in ${cov_dir}/"
}

echo "============================================================"
echo " SpiderMap Test Runner"
echo " Build dir:   ${BUILD_DIR}"
echo " Unit:        ${RUN_UNIT}"
echo " Integration: ${RUN_INTEGRATION}"
echo " Benchmarks:  ${RUN_BENCHMARKS}"
echo " Coverage:    ${COVERAGE}"
echo "============================================================"

if [ ! -d "$BUILD_DIR" ] || [ ! -f "$BUILD_DIR/Makefile" ]; then
    echo ""
    echo "Build directory not found. Building first..."
    CMAKE_C_FLAGS=""
    if [ "$COVERAGE" = "yes" ]; then
        CMAKE_C_FLAGS="--coverage -fprofile-arcs -ftest-coverage"
    fi
    cmake -B "$BUILD_DIR" -S "$PROJECT_DIR" \
        -DCMAKE_BUILD_TYPE=Debug \
        -DSP_ENABLE_TESTS=ON \
        ${CMAKE_C_FLAGS:+-DCMAKE_C_FLAGS="$CMAKE_C_FLAGS"}
    cmake --build "$BUILD_DIR" -j "$JOBS"
fi

if [ "$RUN_UNIT" = "yes" ]; then
    run_test_group "Unit Tests" "unit_" "$BUILD_DIR" || true
fi

if [ "$RUN_INTEGRATION" = "yes" ]; then
    run_test_group "Integration Tests" "integration_" "$BUILD_DIR" || true
fi

if [ "$RUN_BENCHMARKS" = "yes" ]; then
    echo ""
    echo "============================================================"
    echo " Benchmarks"
    echo "============================================================"
    if [ -x "$BUILD_DIR/tests/benchmark/bench_scanner" ]; then
        "$BUILD_DIR/tests/benchmark/bench_scanner"
    else
        echo "  Benchmark binary not found. Build with: cmake --build build"
        TOTAL_SKIP=$((TOTAL_SKIP + 1))
    fi
fi

if [ "$COVERAGE" = "yes" ]; then
    generate_coverage
fi

echo ""
echo "============================================================"
echo " Summary"
echo "============================================================"
echo "  Passed:  ${TOTAL_PASS}"
echo "  Failed:  ${TOTAL_FAIL}"
echo "  Skipped: ${TOTAL_SKIP}"
echo "============================================================"

exit "$TOTAL_FAIL"
