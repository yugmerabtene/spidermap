# Plugin Development

SpiderMap supports dynamic plugins for extending functionality. Plugins are shared objects (`.so` files) loaded at runtime via `dlopen()`.

## Table of Contents

- [Overview](#overview)
- [Plugin Lifecycle](#plugin-lifecycle)
- [Plugin Structure](#plugin-structure)
- [Plugin API](#plugin-api)
- [Plugin Categories](#plugin-categories)
- [Building a Plugin](#building-a-plugin)
- [Loading and Using Plugins](#loading-and-using-plugins)
- [Dependency Resolution](#dependency-resolution)
- [Example Plugins](#example-plugins)
- [Best Practices](#best-practices)

## Overview

The plugin system enables extending SpiderMap without modifying the core codebase. Plugins can:

- Perform custom enumeration on discovered hosts and ports
- Run vulnerability checks against detected services
- Generate custom reports
- Implement discovery protocols
- Send raw packets

Plugins are written in C and compiled as shared objects. They interact with SpiderMap through a stable API that provides access to scan results, logging, and packet sending.

## Plugin Lifecycle

```
  Load         Init          Run         Cleanup       Unload
    │            │             │             │            │
    ▼            ▼             ▼             ▼            ▼
┌────────┐  ┌────────┐  ┌──────────┐  ┌──────────┐  ┌────────┐
│ dlopen │─▶│ init() │─▶│  run()   │─▶│cleanup() │─▶│dlclose │
└────────┘  └────────┘  └──────────┘  └──────────┘  └────────┘
  LOADED      INIT        RUNNING       STOPPED      UNLOADED
```

### States

| State | Description |
|-------|-------------|
| `SP_PLUGIN_STATE_LOADED` | Plugin shared object loaded, info validated |
| `SP_PLUGIN_STATE_INIT` | Plugin `init()` called successfully |
| `SP_PLUGIN_STATE_RUNNING` | Plugin `run()` executing |
| `SP_PLUGIN_STATE_STOPPED` | Plugin `run()` completed |
| `SP_PLUGIN_STATE_ERROR` | Plugin encountered an error |

## Plugin Structure

Every plugin must export a `spidermap_plugin_init` function that fills in a `sp_plugin_info_t` structure:

```c
#include <spidermap/plugin.h>
#include <spidermap/types.h>
#include <string.h>

static sp_err_t my_plugin_init(sp_plugin_ctx_t *pctx) {
    return SP_OK;
}

static sp_err_t my_plugin_run(sp_plugin_ctx_t *pctx) {
    return SP_OK;
}

static sp_err_t my_plugin_cleanup(sp_plugin_ctx_t *pctx) {
    return SP_OK;
}

sp_err_t spidermap_plugin_init(sp_plugin_info_t *info) {
    if (!info) return SP_ERR_INVAL;

    memset(info, 0, sizeof(*info));
    info->magic       = SP_PLUGIN_MAGIC;
    info->api_version = SP_PLUGIN_API_VERSION;
    info->name        = "my_plugin";
    info->version     = "1.0.0";
    info->description = "Description of what this plugin does";
    info->author      = "Author Name";
    info->category    = SP_PLUGIN_CAT_ENUM;
    info->depend_count = 0;
    info->init        = my_plugin_init;
    info->run         = my_plugin_run;
    info->cleanup     = my_plugin_cleanup;

    return SP_OK;
}
```

### Required Fields

| Field | Type | Description |
|-------|------|-------------|
| `magic` | `uint32_t` | Must be `SP_PLUGIN_MAGIC` (0x53504C47) |
| `api_version` | `uint32_t` | Must be `SP_PLUGIN_API_VERSION` (1) |
| `name` | `const char *` | Unique plugin name |
| `version` | `const char *` | Plugin version string |
| `init` | function pointer | Initialization function (required) |
| `run` | function pointer | Main execution function (required) |
| `cleanup` | function pointer | Cleanup function (required) |

### Optional Fields

| Field | Type | Description |
|-------|------|-------------|
| `description` | `const char *` | Human-readable description |
| `author` | `const char *` | Plugin author |
| `category` | `sp_plugin_category_t` | Plugin category |
| `depends` | `const char *[16]` | Array of dependency plugin names |
| `depend_count` | `size_t` | Number of dependencies |

## Plugin API

Plugins interact with SpiderMap through the plugin context (`sp_plugin_ctx_t`).

### Plugin Context

```c
typedef struct {
    sp_plugin_state_t       state;
    const char             *name;
    const char             *version;
    sp_plugin_category_t    category;
    const sp_host_result_t *hosts;
    size_t                  host_count;
    void                   *userdata;
} sp_plugin_ctx_t;
```

### API Functions

#### Logging

```c
sp_err_t sp_plugin_api_log(const sp_plugin_ctx_t *pctx, int level,
                           const char *fmt, ...);
```

Log a message. Levels: 0=error, 1=warn, 2=info, 3=debug, 4=trace.

```c
sp_plugin_api_log(pctx, 2, "Found %d open ports on host", count);
```

#### Accessing Scan Results

```c
sp_err_t sp_plugin_api_get_hosts(const sp_plugin_ctx_t *pctx,
                                  const sp_host_result_t **hosts,
                                  size_t *count);
```

Retrieves the array of scanned hosts and their port results.

```c
const sp_scan_result_t *sp_plugin_api_get_results(const sp_plugin_ctx_t *pctx);
```

Retrieves the complete scan result structure.

#### Sending Raw Packets

```c
sp_err_t sp_plugin_api_send_raw(const sp_plugin_ctx_t *pctx,
                                 const void *packet, size_t len,
                                 const sp_addr_t *dst);
```

Sends a raw packet to a destination address.

#### User Data

```c
sp_err_t sp_plugin_api_set_userdata(sp_plugin_ctx_t *pctx, void *data);
void    *sp_plugin_api_get_userdata(const sp_plugin_ctx_t *pctx);
```

Store and retrieve per-plugin private data. Useful for maintaining state between `init()`, `run()`, and `cleanup()`.

## Plugin Categories

```c
typedef enum {
    SP_PLUGIN_CAT_SCAN     = 0,  // Custom scan types
    SP_PLUGIN_CAT_ENUM     = 1,  // Enumeration (HTTP, SNMP, etc.)
    SP_PLUGIN_CAT_VULN     = 2,  // Vulnerability checks
    SP_PLUGIN_CAT_REPORT   = 3,  // Custom reporting
    SP_PLUGIN_CAT_DISCOVER = 4,  // Discovery protocols
    SP_PLUGIN_CAT_MISC     = 5   // Miscellaneous
} sp_plugin_category_t;
```

| Category | Use Case |
|----------|----------|
| `SCAN` | Implement custom scanning techniques |
| `ENUM` | Enumerate services (HTTP directories, SMTP users, etc.) |
| `VULN` | Check for known vulnerabilities |
| `REPORT` | Generate custom output formats |
| `DISCOVER` | Implement network discovery protocols |
| `MISC` | Other extensions |

## Building a Plugin

### Compilation

```bash
gcc -shared -fPIC -o my_plugin.so my_plugin.c -I/usr/local/include
```

### CMake Integration

```cmake
add_library(my_plugin SHARED my_plugin.c)
target_include_directories(my_plugin PRIVATE ${CMAKE_SOURCE_DIR}/include)
set_target_properties(my_plugin PROPERTIES PREFIX "")
```

### Compiler Flags

- `-shared`: Produce a shared object
- `-fPIC`: Position-independent code (required for shared libraries)
- `-I<path>`: Include path for SpiderMap headers

## Loading and Using Plugins

### Command Line

```bash
# Load a single plugin
spidermap --plugin my_plugin --plugin-dir /path/to/plugins -sS 192.168.1.1

# Load multiple plugins
spidermap --plugin example --plugin http_enum -sS -sV 192.168.1.0/24
```

### Library API

```c
sp_err_t sp_plugin_load(sp_ctx_t *ctx, const char *name);
sp_err_t sp_plugin_unload(sp_ctx_t *ctx, const char *name);
sp_err_t sp_plugin_list(sp_ctx_t *ctx, const char **names, size_t *count);
```

### Plugin Registry (Internal)

```c
sp_plugin_registry_t reg;
sp_plugin_registry_init(&reg);

sp_plugin_handle_t *handle = NULL;
sp_plugin_load(&reg, "/path/to/my_plugin.so", &handle);

sp_plugin_ctx_t pctx = {0};
sp_plugin_init(handle, &pctx);
sp_plugin_run(handle, &pctx);
sp_plugin_cleanup(handle, &pctx);

sp_plugin_registry_destroy(&reg);
```

## Dependency Resolution

Plugins can declare dependencies on other plugins:

```c
info->depends[0] = "example";
info->depend_count = 1;
```

The plugin system resolves dependencies before initialization. If a dependency is missing, the plugin fails to load with `SP_ERR_PLUGIN`.

```c
sp_err_t sp_plugin_resolve_deps(const sp_plugin_registry_t *reg,
                                 const sp_plugin_handle_t *handle);
```

## Example Plugins

### Basic Plugin (Log Open Ports)

```c
#include <spidermap/plugin.h>
#include <spidermap/types.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

static sp_err_t example_init(sp_plugin_ctx_t *pctx) {
    sp_plugin_api_log(pctx, 2, "example plugin initialized");
    return SP_OK;
}

static sp_err_t example_run(sp_plugin_ctx_t *pctx) {
    const sp_host_result_t *hosts = NULL;
    size_t host_count = 0;

    sp_err_t err = sp_plugin_api_get_hosts(pctx, &hosts, &host_count);
    if (err != SP_OK) return err;

    for (size_t i = 0; i < host_count; i++) {
        const sp_host_result_t *host = &hosts[i];
        if (!host->is_up) continue;

        char addr_buf[64] = "unknown";
        if (host->addr.family == AF_INET) {
            struct in_addr a;
            a.s_addr = host->addr.sa.v4.sin_addr.s_addr;
            inet_ntop(AF_INET, &a, addr_buf, sizeof(addr_buf));
        }

        for (size_t p = 0; p < host->port_count; p++) {
            const sp_port_result_t *port = &host->ports[p];
            if (port->state == SP_PORT_OPEN) {
                sp_plugin_api_log(pctx, 2, "  %s:%u %s %s",
                    addr_buf, port->port,
                    port->service, sp_port_state_str(port->state));
            }
        }
    }

    return SP_OK;
}

static sp_err_t example_cleanup(sp_plugin_ctx_t *pctx) {
    return SP_OK;
}

sp_err_t spidermap_plugin_init(sp_plugin_info_t *info) {
    if (!info) return SP_ERR_INVAL;
    memset(info, 0, sizeof(*info));
    info->magic       = SP_PLUGIN_MAGIC;
    info->api_version = SP_PLUGIN_API_VERSION;
    info->name        = "example";
    info->version     = "1.0.0";
    info->description = "Example plugin that logs all open ports";
    info->author      = "SpiderMap Team";
    info->category    = SP_PLUGIN_CAT_ENUM;
    info->init        = example_init;
    info->run         = example_run;
    info->cleanup     = example_cleanup;
    return SP_OK;
}
```

### HTTP Enumeration Plugin

The `http_enum` plugin (included in `plugins/http_enum.c`) demonstrates:

- Using `userdata` for per-plugin state
- Filtering hosts and ports by criteria
- Extracting service information from scan results
- Processing web server headers

### Vulnerability Check Plugin Template

```c
#include <spidermap/plugin.h>
#include <spidermap/types.h>
#include <string.h>

typedef struct {
    size_t vulns_found;
} vuln_check_data_t;

static sp_err_t vuln_init(sp_plugin_ctx_t *pctx) {
    vuln_check_data_t *data = calloc(1, sizeof(vuln_check_data_t));
    if (!data) return SP_ERR_NOMEM;
    sp_plugin_api_set_userdata(pctx, data);
    return SP_OK;
}

static sp_err_t vuln_run(sp_plugin_ctx_t *pctx) {
    vuln_check_data_t *data = sp_plugin_api_get_userdata(pctx);
    const sp_host_result_t *hosts = NULL;
    size_t host_count = 0;

    sp_plugin_api_get_hosts(pctx, &hosts, &host_count);

    for (size_t i = 0; i < host_count; i++) {
        if (!hosts[i].is_up) continue;
        for (size_t p = 0; p < hosts[i].port_count; p++) {
            const sp_port_result_t *port = &hosts[i].ports[p];
            if (port->state != SP_PORT_OPEN) continue;
            // Check for vulnerabilities based on service/version
        }
    }

    sp_plugin_api_log(pctx, 2, "Found %zu vulnerabilities", data->vulns_found);
    return SP_OK;
}

static sp_err_t vuln_cleanup(sp_plugin_ctx_t *pctx) {
    free(sp_plugin_api_get_userdata(pctx));
    sp_plugin_api_set_userdata(pctx, NULL);
    return SP_OK;
}

sp_err_t spidermap_plugin_init(sp_plugin_info_t *info) {
    if (!info) return SP_ERR_INVAL;
    memset(info, 0, sizeof(*info));
    info->magic       = SP_PLUGIN_MAGIC;
    info->api_version = SP_PLUGIN_API_VERSION;
    info->name        = "vuln_check";
    info->version     = "1.0.0";
    info->description = "Custom vulnerability checker";
    info->category    = SP_PLUGIN_CAT_VULN;
    info->init        = vuln_init;
    info->run         = vuln_run;
    info->cleanup     = vuln_cleanup;
    return SP_OK;
}
```

## Best Practices

### Memory Management

- Always free allocated memory in `cleanup()`
- Use `sp_plugin_api_set_userdata()` to store plugin state
- Check return values of all API calls
- Handle `SP_ERR_NOMEM` gracefully

### Error Handling

- Return `SP_OK` on success
- Return appropriate error codes on failure
- Log errors with `sp_plugin_api_log()` at level 0 (error)
- Never call `exit()` from a plugin

### Thread Safety

- Plugins run in the main thread after scanning completes
- Do not spawn threads unless necessary
- If threading is needed, ensure proper synchronization
- Do not modify shared scan results

### Naming Conventions

- Plugin names must be unique across all loaded plugins
- Use descriptive names: `http_enum`, `ssl_check`, `smb_audit`
- Version strings should follow semantic versioning: `"1.0.0"`

### Validation

- Always validate the `info` pointer in `spidermap_plugin_init()`
- Set `magic` to `SP_PLUGIN_MAGIC` and `api_version` to `SP_PLUGIN_API_VERSION`
- The plugin system validates these fields on load

## See Also

- [API Reference](API.md) - Core library API
- [Architecture](Architecture.md) - Plugin system internals
- [Contributing](Contributing.md) - Contribution guidelines
