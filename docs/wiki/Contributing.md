# Contributing

Guidelines for contributing to SpiderMap.

## Table of Contents

- [Getting Started](#getting-started)
- [Development Environment](#development-environment)
- [Code Style](#code-style)
- [Building for Development](#building-for-development)
- [Testing](#testing)
- [Adding a New Scan Type](#adding-a-new-scan-type)
- [Adding a New Output Format](#adding-a-new-output-format)
- [Plugin Contributions](#plugin-contributions)
- [Pull Request Process](#pull-request-process)
- [Reporting Bugs](#reporting-bugs)
- [Feature Requests](#feature-requests)

## Getting Started

1. Fork the repository on GitHub
2. Clone your fork locally
3. Create a feature branch
4. Make your changes
5. Run tests
6. Submit a pull request

```bash
git clone https://github.com/your-username/spidermap.git
cd spidermap
git checkout -b feature/my-feature
```

## Development Environment

### Required Tools

| Tool | Version | Purpose |
|------|---------|---------|
| GCC or Clang | GCC 7+ / Clang 5+ | C compiler |
| CMake | 3.16+ | Build system |
| Make / Ninja | Any | Build backend |
| clang-format | 14+ | Code formatting |
| Valgrind | 3.18+ | Memory checking |
| lcov | 2.0+ | Code coverage (optional) |

### Recommended Tools

| Tool | Purpose |
|------|---------|
| GDB | Debugging |
| AddressSanitizer | Memory error detection |
| cppcheck | Static analysis |
| Wireshark | Packet analysis |

## Code Style

SpiderMap uses `clang-format` for consistent code formatting.

### Format Configuration

The `.clang-format` file in the repository root defines the style:

```yaml
BasedOnStyle: LLVM
IndentWidth: 4
ColumnLimit: 100
AllowShortFunctionsOnASingleLine: Inline
SortIncludes: true
```

### Formatting Code

```bash
# Format all source files
find src include -name "*.c" -o -name "*.h" | xargs clang-format -i

# Format a single file
clang-format -i src/core/scanner.c
```

### Naming Conventions

| Element | Convention | Example |
|---------|-----------|---------|
| Functions | `sp_module_action` | `sp_scanner_start` |
| Types | `sp_type_name_t` | `sp_port_result_t` |
| Enums | `SP_MODULE_VALUE` | `SP_SCAN_SYN` |
| Constants | `SP_MODULE_MAX_VALUE` | `SP_MAX_PORTS` |
| Structs | `sp_module_t` | `sp_ctx_t` |
| Local variables | `snake_case` | `port_count` |
| Macros | `SP_UPPER_CASE` | `SP_OK` |

### Error Handling

All functions that can fail should return `sp_err_t`:

```c
sp_err_t my_function(sp_ctx_t *ctx, int param) {
    if (!ctx) return SP_ERR_INVAL;
    if (param < 0) return SP_ERR_INVAL;

    void *ptr = malloc(sizeof(int));
    if (!ptr) return SP_ERR_NOMEM;

    // ... do work ...

    return SP_OK;
}
```

### Memory Management

- Always check `malloc`/`calloc` return values
- Free all allocated memory before returning
- Use memory pools (`sp_pool_t`) for high-frequency allocations
- Run Valgrind to check for leaks before submitting

### Comments

- Use comments sparingly; code should be self-documenting
- Document public API functions with parameter descriptions
- Use `TODO:` for known issues that need future attention
- No trailing whitespace

### Header Guards

All headers use include guards:

```c
#ifndef SPIDERMAP_MODULE_H
#define SPIDERMAP_MODULE_H

// ... content ...

#endif
```

## Building for Development

### Debug Build

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Debug -DSP_ENABLE_TESTS=ON
make -j$(nproc)
```

### With Sanitizers

```bash
# AddressSanitizer
cmake .. -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address -fno-omit-frame-pointer" \
  -DSP_ENABLE_TESTS=ON

# ThreadSanitizer
cmake .. -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=thread" \
  -DSP_ENABLE_TESTS=ON

# UndefinedBehaviorSanitizer
cmake .. -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=undefined" \
  -DSP_ENABLE_TESTS=ON
```

### Using the Build Script

```bash
# Debug build with tests
./scripts/build.sh --debug

# Clean rebuild
./scripts/build.sh --clean --debug
```

## Testing

### Running Tests

```bash
# All tests
cd build && ctest --output-on-failure

# Unit tests only
ctest -R unit --output-on-failure

# Using the test runner
./scripts/run_tests.sh --unit
./scripts/run_tests.sh --all
```

### Test Structure

```
tests/
├── unit/
│   ├── test_scanner.c     # Scanner tests
│   ├── test_packet.c      # Packet construction tests
│   ├── test_output.c      # Output format tests
│   ├── test_plugin.c      # Plugin system tests
│   ├── test_timing.c      # Timing/congestion tests
│   └── test_util.c        # Utility function tests
├── benchmark/
│   └── bench_scanner.c    # Performance benchmarks
└── CMakeLists.txt
```

### Writing Tests

Tests should cover:
- Normal operation (happy path)
- Error conditions
- Edge cases (empty input, maximum values)
- Memory management (no leaks)

```c
#include <stdio.h>
#include <assert.h>
#include "spidermap/types.h"

static void test_port_state_str(void) {
    assert(strcmp(sp_port_state_str(SP_PORT_OPEN), "open") == 0);
    assert(strcmp(sp_port_state_str(SP_PORT_CLOSED), "closed") == 0);
    assert(strcmp(sp_port_state_str(SP_PORT_FILTERED), "filtered") == 0);
    printf("test_port_state_str: PASSED\n");
}

static void test_err_str(void) {
    assert(strcmp(sp_err_str(SP_OK), "success") == 0);
    assert(strcmp(sp_err_str(SP_ERR_NOMEM), "out of memory") == 0);
    printf("test_err_str: PASSED\n");
}

int main(void) {
    test_port_state_str();
    test_err_str();
    printf("All tests passed.\n");
    return 0;
}
```

### Memory Leak Testing

```bash
# Check for memory leaks
valgrind --leak-check=full --show-leak-kinds=all \
  --error-exitcode=1 \
  ./spidermap -sT 127.0.0.1 -p 80

# Check for thread errors
valgrind --tool=helgrind ./spidermap -sT 127.0.0.1 -p 80
```

### Code Coverage

```bash
# Generate coverage report
./scripts/run_tests.sh --coverage

# View HTML report
open build/coverage/html/index.html
```

### Benchmarks

```bash
# Run benchmarks
./scripts/run_tests.sh --benchmarks

# Or directly
./build/tests/benchmark/bench_scanner
```

## Adding a New Scan Type

1. Add the enum value to `sp_scan_type_t` in `include/spidermap/types.h`
2. Add the string representation in `sp_scan_type_str()`
3. Create header: `include/spidermap/new_scan.h`
4. Create source: `src/scan/new_scan.c`
5. Implement `init`, `execute`, and `cleanup` functions
6. Register in the scan dispatcher in `src/core/scanner.c`
7. Add command-line option in `src/core/config.c`
8. Add to `CMakeLists.txt` source list
9. Write tests in `tests/unit/`

### Template

```c
// include/spidermap/new_scan.h
#ifndef SPIDERMAP_NEW_SCAN_H
#define SPIDERMAP_NEW_SCAN_H

#include "spidermap/types.h"

sp_err_t sp_new_scan_init(sp_ctx_t *ctx);
sp_err_t sp_new_scan_execute(sp_ctx_t *ctx, const sp_target_t *target);
sp_err_t sp_new_scan_cleanup(sp_ctx_t *ctx);

#endif
```

```c
// src/scan/new_scan.c
#include "spidermap/new_scan.h"
#include "internal/spidermap_internal.h"

sp_err_t sp_new_scan_init(sp_ctx_t *ctx) {
    if (!ctx) return SP_ERR_INVAL;
    // Allocate scan-specific state
    return SP_OK;
}

sp_err_t sp_new_scan_execute(sp_ctx_t *ctx, const sp_target_t *target) {
    if (!ctx || !target) return SP_ERR_INVAL;
    // Implement scan logic
    return SP_OK;
}

sp_err_t sp_new_scan_cleanup(sp_ctx_t *ctx) {
    if (!ctx) return SP_ERR_INVAL;
    // Free scan-specific state
    return SP_OK;
}
```

## Adding a New Output Format

1. Add the enum value to `sp_output_format_t` in `include/spidermap/types.h`
2. Create source: `src/output/new_output.c`
3. Implement `write_header`, `write_host`, `write_footer` functions
4. Register in `src/output/stream_output.c`
5. Add command-line option in `src/core/config.c`
6. Add to `CMakeLists.txt`

## Plugin Contributions

Plugins can be contributed to the `plugins/` directory. Requirements:

- Follow the plugin API (`include/spidermap/plugin.h`)
- Include a description and author
- Export `spidermap_plugin_init` entry point
- Handle errors gracefully
- Free all memory in `cleanup()`
- Include documentation comments

See [Plugin Development](Plugins.md) for details.

## Pull Request Process

### Before Submitting

1. **Format code**: Run `clang-format` on all modified files
2. **Build**: Ensure the project builds without warnings
3. **Test**: All existing tests must pass
4. **Add tests**: New features must include tests
5. **Check memory**: Run Valgrind to verify no leaks
6. **Update docs**: Update relevant wiki pages if needed

### PR Checklist

- [ ] Code compiles without warnings (`-Wall -Wextra -Werror`)
- [ ] All tests pass (`ctest --output-on-failure`)
- [ ] No memory leaks (Valgrind clean)
- [ ] Code formatted with `clang-format`
- [ ] New tests added for new functionality
- [ ] Documentation updated
- [ ] Commit messages are clear and descriptive

### Commit Messages

Use clear, imperative commit messages:

```
Add TCP Maimon scan type

Implement Maimon scan (FIN+ACK) as described in the original
research by Uriel Maimon. The scan sends FIN+ACK packets and
classifies ports based on RST response presence.

Fixes #42
```

### Review Process

1. Submit PR against the `main` branch
2. CI runs tests and checks
3. Maintainer reviews code
4. Address review feedback
5. PR is merged after approval

## Reporting Bugs

When reporting bugs, include:

1. **SpiderMap version**: `spidermap --version`
2. **OS and version**: `uname -a` or `lsb_release -a`
3. **Compiler**: `gcc --version` or `clang --version`
4. **Command line**: The exact command that triggered the bug
5. **Expected behavior**: What should have happened
6. **Actual behavior**: What actually happened
7. **Debug output**: Run with `-d` flag and include output
8. **Backtrace**: If crashed, include a GDB backtrace

```bash
# Get debug output
spidermap -sS -d 192.168.1.1 2>&1 | tee debug.log

# Get backtrace on crash
gdb --args ./spidermap -sS 192.168.1.1
(gdb) run
(gdb) bt
```

## Feature Requests

Feature requests are welcome. When proposing a feature:

1. Check existing issues to avoid duplicates
2. Describe the use case and motivation
3. Suggest an implementation approach if possible
4. Consider backward compatibility

## See Also

- [Architecture](Architecture.md) - Internal design for understanding the codebase
- [API Reference](API.md) - Public API documentation
- [Plugin Development](Plugins.md) - Plugin contribution guidelines
