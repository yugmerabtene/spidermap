#include "spidermap/plugin.h"
#include "spidermap/types.h"

#include <stdlib.h>
#include <string.h>

sp_err_t sp_plugin_registry_init(sp_plugin_registry_t *reg) {
    if (!reg) return SP_ERR_INVAL;

    memset(reg, 0, sizeof(*reg));
    reg->initialized = true;
    return SP_OK;
}

void sp_plugin_registry_destroy(sp_plugin_registry_t *reg) {
    if (!reg || !reg->initialized) return;

    for (size_t i = 0; i < reg->count; i++) {
        sp_plugin_handle_t *h = &reg->plugins[i];
        if (h->dl_handle) {
            dlclose(h->dl_handle);
            h->dl_handle = NULL;
        }
    }

    memset(reg, 0, sizeof(*reg));
}

sp_err_t sp_plugin_registry_register(sp_plugin_registry_t *reg, sp_plugin_handle_t *handle) {
    if (!reg || !handle) return SP_ERR_INVAL;
    if (!reg->initialized) return SP_ERR_INVAL;

    for (size_t i = 0; i < reg->count; i++) {
        if (reg->plugins[i].info.name && handle->info.name &&
            strcmp(reg->plugins[i].info.name, handle->info.name) == 0) {
            return SP_ERR_EXISTS;
        }
    }

    if (reg->count >= SP_MAX_PLUGINS) return SP_ERR_OVERFLOW;

    memcpy(&reg->plugins[reg->count], handle, sizeof(*handle));
    reg->count++;
    return SP_OK;
}

sp_err_t sp_plugin_registry_unregister(sp_plugin_registry_t *reg, const char *name) {
    if (!reg || !name) return SP_ERR_INVAL;
    if (!reg->initialized) return SP_ERR_INVAL;

    for (size_t i = 0; i < reg->count; i++) {
        if (reg->plugins[i].info.name &&
            strcmp(reg->plugins[i].info.name, name) == 0) {
            for (size_t j = i; j < reg->count - 1; j++) {
                memcpy(&reg->plugins[j], &reg->plugins[j + 1], sizeof(sp_plugin_handle_t));
            }
            reg->count--;
            memset(&reg->plugins[reg->count], 0, sizeof(sp_plugin_handle_t));
            return SP_OK;
        }
    }

    return SP_ERR_NOTFOUND;
}

sp_plugin_handle_t *sp_plugin_registry_find(const sp_plugin_registry_t *reg, const char *name) {
    if (!reg || !name || !reg->initialized) return NULL;

    for (size_t i = 0; i < reg->count; i++) {
        if (reg->plugins[i].info.name &&
            strcmp(reg->plugins[i].info.name, name) == 0) {
            return (sp_plugin_handle_t *)&reg->plugins[i];
        }
    }

    return NULL;
}

sp_err_t sp_plugin_registry_list(const sp_plugin_registry_t *reg, const char **names, size_t *count) {
    if (!reg || !names || !count) return SP_ERR_INVAL;
    if (!reg->initialized) return SP_ERR_INVAL;

    for (size_t i = 0; i < reg->count; i++) {
        names[i] = reg->plugins[i].info.name;
    }

    *count = reg->count;
    return SP_OK;
}

size_t sp_plugin_registry_count(const sp_plugin_registry_t *reg) {
    if (!reg || !reg->initialized) return 0;
    return reg->count;
}

sp_err_t sp_plugin_registry_list_by_category(const sp_plugin_registry_t *reg,
                                              sp_plugin_category_t cat,
                                              const char **names, size_t *count) {
    if (!reg || !names || !count) return SP_ERR_INVAL;
    if (!reg->initialized) return SP_ERR_INVAL;
    if (cat >= SP_PLUGIN_CAT_COUNT) return SP_ERR_INVAL;

    size_t found = 0;
    for (size_t i = 0; i < reg->count; i++) {
        if (reg->plugins[i].info.category == cat) {
            names[found++] = reg->plugins[i].info.name;
        }
    }

    *count = found;
    return SP_OK;
}
