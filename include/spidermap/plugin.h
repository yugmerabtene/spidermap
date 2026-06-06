#ifndef SPIDERMAP_PLUGIN_H
#define SPIDERMAP_PLUGIN_H

#include "types.h"
#include <dlfcn.h>

#define SP_PLUGIN_API_VERSION 1
#define SP_PLUGIN_MAGIC       0x53504C47

typedef enum {
    SP_PLUGIN_CAT_SCAN     = 0,
    SP_PLUGIN_CAT_ENUM     = 1,
    SP_PLUGIN_CAT_VULN     = 2,
    SP_PLUGIN_CAT_REPORT   = 3,
    SP_PLUGIN_CAT_DISCOVER = 4,
    SP_PLUGIN_CAT_MISC     = 5,
    SP_PLUGIN_CAT_COUNT    = 6
} sp_plugin_category_t;

typedef enum {
    SP_PLUGIN_STATE_LOADED   = 0,
    SP_PLUGIN_STATE_INIT     = 1,
    SP_PLUGIN_STATE_RUNNING  = 2,
    SP_PLUGIN_STATE_STOPPED  = 3,
    SP_PLUGIN_STATE_ERROR    = 4
} sp_plugin_state_t;

typedef struct sp_plugin_ctx sp_plugin_ctx_t;

typedef struct {
    uint32_t              magic;
    uint32_t              api_version;
    const char           *name;
    const char           *version;
    const char           *description;
    const char           *author;
    sp_plugin_category_t  category;
    const char           *depends[16];
    size_t                depend_count;
    sp_err_t            (*init)(sp_plugin_ctx_t *pctx);
    sp_err_t            (*run)(sp_plugin_ctx_t *pctx);
    sp_err_t            (*cleanup)(sp_plugin_ctx_t *pctx);
} sp_plugin_info_t;

typedef sp_err_t (*sp_plugin_entry_fn)(sp_plugin_info_t *info);

typedef struct sp_plugin_ctx {
    sp_plugin_state_t state;
    const char       *name;
    const char       *version;
    sp_plugin_category_t category;
    const sp_host_result_t *hosts;
    size_t            host_count;
    void             *userdata;
} sp_plugin_ctx_t;

typedef struct {
    void             *dl_handle;
    sp_plugin_info_t  info;
    sp_plugin_state_t state;
    bool              validated;
} sp_plugin_handle_t;

typedef struct {
    sp_plugin_handle_t plugins[SP_MAX_PLUGINS];
    size_t             count;
    bool               initialized;
} sp_plugin_registry_t;

sp_err_t sp_plugin_registry_init(sp_plugin_registry_t *reg);
void     sp_plugin_registry_destroy(sp_plugin_registry_t *reg);
sp_err_t sp_plugin_registry_register(sp_plugin_registry_t *reg, sp_plugin_handle_t *handle);
sp_err_t sp_plugin_registry_unregister(sp_plugin_registry_t *reg, const char *name);
sp_plugin_handle_t *sp_plugin_registry_find(const sp_plugin_registry_t *reg, const char *name);
sp_err_t sp_plugin_registry_list(const sp_plugin_registry_t *reg, const char **names, size_t *count);
size_t   sp_plugin_registry_count(const sp_plugin_registry_t *reg);
sp_err_t sp_plugin_registry_list_by_category(const sp_plugin_registry_t *reg,
                                              sp_plugin_category_t cat,
                                              const char **names, size_t *count);

sp_err_t sp_plugin_load(sp_plugin_registry_t *reg, const char *path, sp_plugin_handle_t **out);
sp_err_t sp_plugin_validate(const sp_plugin_info_t *info);
sp_err_t sp_plugin_init(sp_plugin_handle_t *handle, sp_plugin_ctx_t *pctx);
sp_err_t sp_plugin_run(sp_plugin_handle_t *handle, sp_plugin_ctx_t *pctx);
sp_err_t sp_plugin_cleanup(sp_plugin_handle_t *handle, sp_plugin_ctx_t *pctx);
sp_err_t sp_plugin_unload(sp_plugin_registry_t *reg, const char *name);
sp_err_t sp_plugin_resolve_deps(const sp_plugin_registry_t *reg, const sp_plugin_handle_t *handle);

const char *sp_plugin_category_str(sp_plugin_category_t cat);
const char *sp_plugin_state_str(sp_plugin_state_t state);

sp_err_t sp_plugin_api_log(const sp_plugin_ctx_t *pctx, int level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
const sp_scan_result_t *sp_plugin_api_get_results(const sp_plugin_ctx_t *pctx);
sp_err_t sp_plugin_api_get_hosts(const sp_plugin_ctx_t *pctx,
                                  const sp_host_result_t **hosts, size_t *count);
sp_err_t sp_plugin_api_send_raw(const sp_plugin_ctx_t *pctx,
                                 const void *packet, size_t len,
                                 const sp_addr_t *dst);
sp_err_t sp_plugin_api_set_userdata(sp_plugin_ctx_t *pctx, void *data);
void    *sp_plugin_api_get_userdata(const sp_plugin_ctx_t *pctx);

#endif
