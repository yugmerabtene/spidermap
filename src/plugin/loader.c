#include "spidermap/plugin.h"
#include "spidermap/types.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

sp_err_t sp_plugin_load(sp_plugin_registry_t *reg, const char *path, sp_plugin_handle_t **out) {
    if (!reg || !path || !out) return SP_ERR_INVAL;
    if (!reg->initialized) return SP_ERR_INVAL;
    if (reg->count >= SP_MAX_PLUGINS) return SP_ERR_OVERFLOW;

    void *dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!dl) return SP_ERR_PLUGIN;

    sp_plugin_entry_fn entry = (sp_plugin_entry_fn)dlsym(dl, "spidermap_plugin_init");
    if (!entry) {
        dlclose(dl);
        return SP_ERR_PLUGIN;
    }

    sp_plugin_handle_t *handle = &reg->plugins[reg->count];
    memset(handle, 0, sizeof(*handle));
    handle->dl_handle = dl;
    handle->state = SP_PLUGIN_STATE_LOADED;

    sp_err_t err = entry(&handle->info);
    if (err != SP_OK) {
        dlclose(dl);
        return SP_ERR_PLUGIN;
    }

    err = sp_plugin_validate(&handle->info);
    if (err != SP_OK) {
        dlclose(dl);
        return err;
    }

    handle->validated = true;

    err = sp_plugin_resolve_deps(reg, handle);
    if (err != SP_OK) {
        dlclose(dl);
        return err;
    }

    err = sp_plugin_registry_register(reg, handle);
    if (err != SP_OK) {
        dlclose(dl);
        return err;
    }

    *out = handle;
    return SP_OK;
}

sp_err_t sp_plugin_validate(const sp_plugin_info_t *info) {
    if (!info) return SP_ERR_INVAL;

    if (info->magic != SP_PLUGIN_MAGIC) return SP_ERR_PLUGIN;
    if (info->api_version != SP_PLUGIN_API_VERSION) return SP_ERR_PLUGIN;
    if (!info->name || strlen(info->name) == 0) return SP_ERR_PLUGIN;
    if (strlen(info->name) >= SP_MAX_PLUGIN_NAME) return SP_ERR_OVERFLOW;
    if (!info->version) return SP_ERR_PLUGIN;
    if (!info->init || !info->run || !info->cleanup) return SP_ERR_PLUGIN;

    return SP_OK;
}

sp_err_t sp_plugin_init(sp_plugin_handle_t *handle, sp_plugin_ctx_t *pctx) {
    if (!handle || !pctx) return SP_ERR_INVAL;
    if (!handle->validated) return SP_ERR_PLUGIN;
    if (handle->state != SP_PLUGIN_STATE_LOADED) return SP_ERR_PLUGIN;

    sp_err_t err = handle->info.init(pctx);
    if (err != SP_OK) {
        handle->state = SP_PLUGIN_STATE_ERROR;
        return err;
    }

    handle->state = SP_PLUGIN_STATE_INIT;
    return SP_OK;
}

sp_err_t sp_plugin_run(sp_plugin_handle_t *handle, sp_plugin_ctx_t *pctx) {
    if (!handle || !pctx) return SP_ERR_INVAL;
    if (handle->state != SP_PLUGIN_STATE_INIT) return SP_ERR_PLUGIN;

    handle->state = SP_PLUGIN_STATE_RUNNING;
    sp_err_t err = handle->info.run(pctx);
    if (err != SP_OK) {
        handle->state = SP_PLUGIN_STATE_ERROR;
        return err;
    }

    handle->state = SP_PLUGIN_STATE_STOPPED;
    return SP_OK;
}

sp_err_t sp_plugin_cleanup(sp_plugin_handle_t *handle, sp_plugin_ctx_t *pctx) {
    if (!handle || !pctx) return SP_ERR_INVAL;
    if (handle->state == SP_PLUGIN_STATE_LOADED) return SP_OK;

    sp_err_t err = handle->info.cleanup(pctx);
    handle->state = SP_PLUGIN_STATE_STOPPED;
    return err;
}

sp_err_t sp_plugin_unload(sp_plugin_registry_t *reg, const char *name) {
    if (!reg || !name) return SP_ERR_INVAL;

    sp_plugin_handle_t *handle = sp_plugin_registry_find(reg, name);
    if (!handle) return SP_ERR_NOTFOUND;

    if (handle->dl_handle) {
        dlclose(handle->dl_handle);
        handle->dl_handle = NULL;
    }

    return sp_plugin_registry_unregister(reg, name);
}

sp_err_t sp_plugin_resolve_deps(const sp_plugin_registry_t *reg, const sp_plugin_handle_t *handle) {
    if (!reg || !handle) return SP_ERR_INVAL;

    for (size_t i = 0; i < handle->info.depend_count; i++) {
        const char *dep = handle->info.depends[i];
        if (!dep) continue;

        bool found = false;
        for (size_t j = 0; j < reg->count; j++) {
            if (reg->plugins[j].info.name &&
                strcmp(reg->plugins[j].info.name, dep) == 0) {
                found = true;
                break;
            }
        }

        if (!found) return SP_ERR_PLUGIN;
    }

    return SP_OK;
}

const char *sp_plugin_category_str(sp_plugin_category_t cat) {
    switch (cat) {
        case SP_PLUGIN_CAT_SCAN:     return "scan";
        case SP_PLUGIN_CAT_ENUM:     return "enum";
        case SP_PLUGIN_CAT_VULN:     return "vuln";
        case SP_PLUGIN_CAT_REPORT:   return "report";
        case SP_PLUGIN_CAT_DISCOVER: return "discover";
        case SP_PLUGIN_CAT_MISC:     return "misc";
        default:                     return "unknown";
    }
}

const char *sp_plugin_state_str(sp_plugin_state_t state) {
    switch (state) {
        case SP_PLUGIN_STATE_LOADED:  return "loaded";
        case SP_PLUGIN_STATE_INIT:    return "initialized";
        case SP_PLUGIN_STATE_RUNNING: return "running";
        case SP_PLUGIN_STATE_STOPPED: return "stopped";
        case SP_PLUGIN_STATE_ERROR:   return "error";
        default:                      return "unknown";
    }
}
