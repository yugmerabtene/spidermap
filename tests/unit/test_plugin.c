#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "spidermap/types.h"
#include "spidermap/plugin.h"
#include "spidermap/topology.h"

static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST %-50s ", #name); \
    fflush(stdout); \
    if (test_##name()) { tests_passed++; printf("[PASS]\n"); } \
    else { tests_failed++; printf("[FAIL]\n"); } \
} while(0)

static int test_registry_init_destroy(void) {
    sp_plugin_registry_t reg;
    sp_err_t err = sp_plugin_registry_init(&reg);
    if (err != SP_OK) return 0;
    if (!reg.initialized) return 0;
    if (sp_plugin_registry_count(&reg) != 0) return 0;
    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_registry_null_args(void) {
    sp_err_t err = sp_plugin_registry_init(NULL);
    if (err != SP_OK) return 0;

    sp_plugin_registry_destroy(NULL);
    return 1;
}

static int test_registry_register_plugin(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t handle;
    memset(&handle, 0, sizeof(handle));
    handle.info.magic = SP_PLUGIN_MAGIC;
    handle.info.api_version = SP_PLUGIN_API_VERSION;
    handle.info.name = "test_plugin";
    handle.info.version = "1.0.0";
    handle.info.category = SP_PLUGIN_CAT_MISC;
    handle.state = SP_PLUGIN_STATE_LOADED;
    handle.validated = true;

    sp_err_t err = sp_plugin_registry_register(&reg, &handle);
    if (err != SP_OK) { sp_plugin_registry_destroy(&reg); return 0; }
    if (sp_plugin_registry_count(&reg) != 1) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_registry_duplicate(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t handle;
    memset(&handle, 0, sizeof(handle));
    handle.info.magic = SP_PLUGIN_MAGIC;
    handle.info.api_version = SP_PLUGIN_API_VERSION;
    handle.info.name = "dup_plugin";
    handle.info.version = "1.0.0";
    handle.state = SP_PLUGIN_STATE_LOADED;
    handle.validated = true;

    sp_plugin_registry_register(&reg, &handle);
    sp_err_t err = sp_plugin_registry_register(&reg, &handle);
    if (err != SP_ERR_EXISTS) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_registry_unregister(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t handle;
    memset(&handle, 0, sizeof(handle));
    handle.info.name = "removable";
    handle.info.version = "1.0.0";
    handle.state = SP_PLUGIN_STATE_LOADED;
    handle.validated = true;

    sp_plugin_registry_register(&reg, &handle);
    if (sp_plugin_registry_count(&reg) != 1) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_err_t err = sp_plugin_registry_unregister(&reg, "removable");
    if (err != SP_OK) { sp_plugin_registry_destroy(&reg); return 0; }
    if (sp_plugin_registry_count(&reg) != 0) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_registry_find(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t h1, h2;
    memset(&h1, 0, sizeof(h1));
    memset(&h2, 0, sizeof(h2));
    h1.info.name = "alpha";
    h1.info.version = "1.0.0";
    h1.info.category = SP_PLUGIN_CAT_SCAN;
    h1.state = SP_PLUGIN_STATE_LOADED;
    h1.validated = true;
    h2.info.name = "beta";
    h2.info.version = "2.0.0";
    h2.info.category = SP_PLUGIN_CAT_ENUM;
    h2.state = SP_PLUGIN_STATE_LOADED;
    h2.validated = true;

    sp_plugin_registry_register(&reg, &h1);
    sp_plugin_registry_register(&reg, &h2);

    sp_plugin_handle_t *found = sp_plugin_registry_find(&reg, "beta");
    if (!found) { sp_plugin_registry_destroy(&reg); return 0; }
    if (strcmp(found->info.name, "beta") != 0) { sp_plugin_registry_destroy(&reg); return 0; }

    found = sp_plugin_registry_find(&reg, "nonexistent");
    if (found) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_registry_list(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t h1, h2, h3;
    memset(&h1, 0, sizeof(h1)); memset(&h2, 0, sizeof(h2)); memset(&h3, 0, sizeof(h3));
    h1.info.name = "one"; h1.info.version = "1.0"; h1.state = SP_PLUGIN_STATE_LOADED; h1.validated = true;
    h2.info.name = "two"; h2.info.version = "1.0"; h2.state = SP_PLUGIN_STATE_LOADED; h2.validated = true;
    h3.info.name = "three"; h3.info.version = "1.0"; h3.state = SP_PLUGIN_STATE_LOADED; h3.validated = true;

    sp_plugin_registry_register(&reg, &h1);
    sp_plugin_registry_register(&reg, &h2);
    sp_plugin_registry_register(&reg, &h3);

    const char *names[SP_MAX_PLUGINS];
    size_t count = 0;
    sp_err_t err = sp_plugin_registry_list(&reg, names, &count);
    if (err != SP_OK) { sp_plugin_registry_destroy(&reg); return 0; }
    if (count != 3) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_registry_list_by_category(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t h1, h2, h3;
    memset(&h1, 0, sizeof(h1)); memset(&h2, 0, sizeof(h2)); memset(&h3, 0, sizeof(h3));
    h1.info.name = "scanner"; h1.info.version = "1.0"; h1.info.category = SP_PLUGIN_CAT_SCAN;
    h1.state = SP_PLUGIN_STATE_LOADED; h1.validated = true;
    h2.info.name = "enum1"; h2.info.version = "1.0"; h2.info.category = SP_PLUGIN_CAT_ENUM;
    h2.state = SP_PLUGIN_STATE_LOADED; h2.validated = true;
    h3.info.name = "enum2"; h3.info.version = "1.0"; h3.info.category = SP_PLUGIN_CAT_ENUM;
    h3.state = SP_PLUGIN_STATE_LOADED; h3.validated = true;

    sp_plugin_registry_register(&reg, &h1);
    sp_plugin_registry_register(&reg, &h2);
    sp_plugin_registry_register(&reg, &h3);

    const char *names[SP_MAX_PLUGINS];
    size_t count = 0;
    sp_err_t err = sp_plugin_registry_list_by_category(&reg, SP_PLUGIN_CAT_ENUM, names, &count);
    if (err != SP_OK) { sp_plugin_registry_destroy(&reg); return 0; }
    if (count != 2) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_plugin_validate_good(void) {
    sp_plugin_info_t info;
    memset(&info, 0, sizeof(info));
    info.magic = SP_PLUGIN_MAGIC;
    info.api_version = SP_PLUGIN_API_VERSION;
    info.name = "valid";
    info.version = "1.0.0";
    info.init = NULL;
    info.run = NULL;
    info.cleanup = NULL;

    sp_err_t dummy(sp_plugin_ctx_t *p) { (void)p; return SP_OK; }
    info.init = dummy;
    info.run = dummy;
    info.cleanup = dummy;

    sp_err_t err = sp_plugin_validate(&info);
    if (err != SP_OK) return 0;
    return 1;
}

static int test_plugin_validate_bad_magic(void) {
    sp_plugin_info_t info;
    memset(&info, 0, sizeof(info));
    info.magic = 0xDEADBEEF;
    info.api_version = SP_PLUGIN_API_VERSION;
    info.name = "bad";
    info.version = "1.0.0";

    sp_err_t err = sp_plugin_validate(&info);
    if (err != SP_ERR_PLUGIN) return 0;
    return 1;
}

static int test_plugin_validate_bad_version(void) {
    sp_plugin_info_t info;
    memset(&info, 0, sizeof(info));
    info.magic = SP_PLUGIN_MAGIC;
    info.api_version = 999;
    info.name = "bad";
    info.version = "1.0.0";

    sp_err_t err = sp_plugin_validate(&info);
    if (err != SP_ERR_PLUGIN) return 0;
    return 1;
}

static int test_plugin_validate_null_name(void) {
    sp_plugin_info_t info;
    memset(&info, 0, sizeof(info));
    info.magic = SP_PLUGIN_MAGIC;
    info.api_version = SP_PLUGIN_API_VERSION;
    info.name = NULL;
    info.version = "1.0.0";

    sp_err_t err = sp_plugin_validate(&info);
    if (err != SP_ERR_PLUGIN) return 0;
    return 1;
}

static int test_plugin_validate_null_funcs(void) {
    sp_plugin_info_t info;
    memset(&info, 0, sizeof(info));
    info.magic = SP_PLUGIN_MAGIC;
    info.api_version = SP_PLUGIN_API_VERSION;
    info.name = "incomplete";
    info.version = "1.0.0";
    info.init = NULL;
    info.run = NULL;
    info.cleanup = NULL;

    sp_err_t err = sp_plugin_validate(&info);
    if (err != SP_ERR_PLUGIN) return 0;
    return 1;
}

static int test_plugin_category_str(void) {
    if (strcmp(sp_plugin_category_str(SP_PLUGIN_CAT_SCAN), "scan") != 0) return 0;
    if (strcmp(sp_plugin_category_str(SP_PLUGIN_CAT_ENUM), "enum") != 0) return 0;
    if (strcmp(sp_plugin_category_str(SP_PLUGIN_CAT_VULN), "vuln") != 0) return 0;
    if (strcmp(sp_plugin_category_str(SP_PLUGIN_CAT_REPORT), "report") != 0) return 0;
    if (strcmp(sp_plugin_category_str(SP_PLUGIN_CAT_MISC), "misc") != 0) return 0;
    return 1;
}

static int test_plugin_state_str(void) {
    if (strcmp(sp_plugin_state_str(SP_PLUGIN_STATE_LOADED), "loaded") != 0) return 0;
    if (strcmp(sp_plugin_state_str(SP_PLUGIN_STATE_RUNNING), "running") != 0) return 0;
    if (strcmp(sp_plugin_state_str(SP_PLUGIN_STATE_ERROR), "error") != 0) return 0;
    return 1;
}

static int test_plugin_api_userdata(void) {
    sp_plugin_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));

    int mydata = 42;
    sp_err_t err = sp_plugin_api_set_userdata(&pctx, &mydata);
    if (err != SP_OK) return 0;

    void *got = sp_plugin_api_get_userdata(&pctx);
    if (got != &mydata) return 0;
    if (*(int *)got != 42) return 0;

    return 1;
}

static int test_plugin_api_get_hosts_empty(void) {
    sp_plugin_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));

    const sp_host_result_t *hosts = NULL;
    size_t count = 0;
    sp_err_t err = sp_plugin_api_get_hosts(&pctx, &hosts, &count);
    if (err != SP_OK) return 0;
    if (count != 0) return 0;

    return 1;
}

static int test_plugin_api_log(void) {
    sp_plugin_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.name = "test";

    sp_err_t err = sp_plugin_api_log(&pctx, 2, "hello %s %d", "world", 42);
    if (err != SP_OK) return 0;
    return 1;
}

static int test_plugin_dep_resolve_no_deps(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t handle;
    memset(&handle, 0, sizeof(handle));
    handle.info.name = "standalone";
    handle.info.version = "1.0.0";
    handle.info.depend_count = 0;
    handle.state = SP_PLUGIN_STATE_LOADED;
    handle.validated = true;

    sp_err_t err = sp_plugin_resolve_deps(&reg, &handle);
    if (err != SP_OK) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_plugin_dep_resolve_missing(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t handle;
    memset(&handle, 0, sizeof(handle));
    handle.info.name = "dependent";
    handle.info.version = "1.0.0";
    handle.info.depends[0] = "missing_dep";
    handle.info.depend_count = 1;
    handle.state = SP_PLUGIN_STATE_LOADED;
    handle.validated = true;

    sp_err_t err = sp_plugin_resolve_deps(&reg, &handle);
    if (err != SP_ERR_PLUGIN) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_plugin_dep_resolve_found(void) {
    sp_plugin_registry_t reg;
    sp_plugin_registry_init(&reg);

    sp_plugin_handle_t dep;
    memset(&dep, 0, sizeof(dep));
    dep.info.name = "base_lib";
    dep.info.version = "1.0.0";
    dep.state = SP_PLUGIN_STATE_LOADED;
    dep.validated = true;
    sp_plugin_registry_register(&reg, &dep);

    sp_plugin_handle_t handle;
    memset(&handle, 0, sizeof(handle));
    handle.info.name = "dependent";
    handle.info.version = "1.0.0";
    handle.info.depends[0] = "base_lib";
    handle.info.depend_count = 1;
    handle.state = SP_PLUGIN_STATE_LOADED;
    handle.validated = true;

    sp_err_t err = sp_plugin_resolve_deps(&reg, &handle);
    if (err != SP_OK) { sp_plugin_registry_destroy(&reg); return 0; }

    sp_plugin_registry_destroy(&reg);
    return 1;
}

static int test_topo_graph_init_destroy(void) {
    sp_topo_graph_t g;
    sp_err_t err = sp_topo_graph_init(&g);
    if (err != SP_OK) return 0;
    if (sp_topo_node_count(&g) != 0) return 0;
    if (sp_topo_edge_count(&g) != 0) return 0;
    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_add_node(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t node;
    memset(&node, 0, sizeof(node));
    node.type = SP_TOPO_NODE_HOST;
    strncpy(node.hostname, "testhost", SP_MAX_HOSTNAME - 1);

    uint32_t id;
    sp_err_t err = sp_topo_add_node(&g, &node, &id);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }
    if (id != 0) { sp_topo_graph_destroy(&g); return 0; }
    if (sp_topo_node_count(&g) != 1) { sp_topo_graph_destroy(&g); return 0; }

    const sp_topo_node_t *got = sp_topo_get_node(&g, id);
    if (!got) { sp_topo_graph_destroy(&g); return 0; }
    if (strcmp(got->hostname, "testhost") != 0) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_add_edge(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t n1, n2;
    memset(&n1, 0, sizeof(n1)); memset(&n2, 0, sizeof(n2));
    n1.type = SP_TOPO_NODE_ROUTER;
    n2.type = SP_TOPO_NODE_HOST;

    uint32_t id1, id2;
    sp_topo_add_node(&g, &n1, &id1);
    sp_topo_add_node(&g, &n2, &id2);

    uint32_t eid;
    sp_err_t err = sp_topo_add_edge(&g, id1, id2, SP_TOPO_EDGE_WIRED, 1.0, &eid);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }
    if (sp_topo_edge_count(&g) != 1) { sp_topo_graph_destroy(&g); return 0; }

    const sp_topo_edge_t *edge = sp_topo_get_edge(&g, eid);
    if (!edge) { sp_topo_graph_destroy(&g); return 0; }
    if (edge->src_node != id1 || edge->dst_node != id2) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_neighbors(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t nodes[4];
    uint32_t ids[4];
    for (int i = 0; i < 4; i++) {
        memset(&nodes[i], 0, sizeof(nodes[i]));
        nodes[i].type = SP_TOPO_NODE_HOST;
        sp_topo_add_node(&g, &nodes[i], &ids[i]);
    }

    uint32_t eid;
    sp_topo_add_edge(&g, ids[0], ids[1], SP_TOPO_EDGE_WIRED, 1.0, &eid);
    sp_topo_add_edge(&g, ids[0], ids[2], SP_TOPO_EDGE_WIRED, 1.0, &eid);
    sp_topo_add_edge(&g, ids[1], ids[3], SP_TOPO_EDGE_WIRED, 1.0, &eid);

    uint32_t neighbors[SP_TOPO_MAX_NEIGHBORS];
    size_t count = 0;
    sp_err_t err = sp_topo_get_neighbors(&g, ids[0], neighbors, &count);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }
    if (count != 2) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_shortest_path(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t nodes[4];
    uint32_t ids[4];
    for (int i = 0; i < 4; i++) {
        memset(&nodes[i], 0, sizeof(nodes[i]));
        nodes[i].type = SP_TOPO_NODE_HOST;
        sp_topo_add_node(&g, &nodes[i], &ids[i]);
    }

    uint32_t eid;
    sp_topo_add_edge(&g, ids[0], ids[1], SP_TOPO_EDGE_WIRED, 1.0, &eid);
    sp_topo_add_edge(&g, ids[1], ids[2], SP_TOPO_EDGE_WIRED, 1.0, &eid);
    sp_topo_add_edge(&g, ids[2], ids[3], SP_TOPO_EDGE_WIRED, 1.0, &eid);
    sp_topo_add_edge(&g, ids[0], ids[3], SP_TOPO_EDGE_WIRED, 10.0, &eid);

    sp_topo_path_t path;
    memset(&path, 0, sizeof(path));
    sp_err_t err = sp_topo_shortest_path(&g, ids[0], ids[3], &path);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }
    if (path.length != 4) { sp_topo_path_free(&path); sp_topo_graph_destroy(&g); return 0; }
    if (path.total_weight != 3.0) { sp_topo_path_free(&path); sp_topo_graph_destroy(&g); return 0; }

    sp_topo_path_free(&path);
    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_shortest_path_no_path(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t n1, n2;
    memset(&n1, 0, sizeof(n1)); memset(&n2, 0, sizeof(n2));
    uint32_t id1, id2;
    sp_topo_add_node(&g, &n1, &id1);
    sp_topo_add_node(&g, &n2, &id2);

    sp_topo_path_t path;
    memset(&path, 0, sizeof(path));
    sp_err_t err = sp_topo_shortest_path(&g, id1, id2, &path);
    if (err != SP_ERR_NOTFOUND) return 0;

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_find_by_hostname(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t n1, n2;
    memset(&n1, 0, sizeof(n1)); memset(&n2, 0, sizeof(n2));
    strncpy(n1.hostname, "router1", SP_MAX_HOSTNAME - 1);
    strncpy(n2.hostname, "server1", SP_MAX_HOSTNAME - 1);

    uint32_t id1, id2;
    sp_topo_add_node(&g, &n1, &id1);
    sp_topo_add_node(&g, &n2, &id2);

    uint32_t found;
    sp_err_t err = sp_topo_find_node_by_hostname(&g, "server1", &found);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }
    if (found != id2) { sp_topo_graph_destroy(&g); return 0; }

    err = sp_topo_find_node_by_hostname(&g, "nonexistent", &found);
    if (err != SP_ERR_NOTFOUND) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_remove_node(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t n1, n2;
    memset(&n1, 0, sizeof(n1)); memset(&n2, 0, sizeof(n2));
    uint32_t id1, id2;
    sp_topo_add_node(&g, &n1, &id1);
    sp_topo_add_node(&g, &n2, &id2);

    uint32_t eid;
    sp_topo_add_edge(&g, id1, id2, SP_TOPO_EDGE_WIRED, 1.0, &eid);

    sp_err_t err = sp_topo_remove_node(&g, id1);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }

    const sp_topo_edge_t *edge = sp_topo_get_edge(&g, eid);
    if (edge->active) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_node_type_str(void) {
    if (strcmp(sp_topo_node_type_str(SP_TOPO_NODE_HOST), "host") != 0) return 0;
    if (strcmp(sp_topo_node_type_str(SP_TOPO_NODE_ROUTER), "router") != 0) return 0;
    if (strcmp(sp_topo_node_type_str(SP_TOPO_NODE_SWITCH), "switch") != 0) return 0;
    if (strcmp(sp_topo_node_type_str(SP_TOPO_NODE_FIREWALL), "firewall") != 0) return 0;
    return 1;
}

static int test_topo_edge_type_str(void) {
    if (strcmp(sp_topo_edge_type_str(SP_TOPO_EDGE_WIRED), "wired") != 0) return 0;
    if (strcmp(sp_topo_edge_type_str(SP_TOPO_EDGE_WIRELESS), "wireless") != 0) return 0;
    if (strcmp(sp_topo_edge_type_str(SP_TOPO_EDGE_VIRTUAL), "virtual") != 0) return 0;
    return 1;
}

static int test_topo_overflow(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t node;
    memset(&node, 0, sizeof(node));
    uint32_t id;

    for (size_t i = 0; i < SP_TOPO_MAX_NODES; i++) {
        sp_err_t err = sp_topo_add_node(&g, &node, &id);
        if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }
    }

    sp_err_t err = sp_topo_add_node(&g, &node, &id);
    if (err != SP_ERR_OVERFLOW) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_export_dot(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t n1, n2;
    memset(&n1, 0, sizeof(n1)); memset(&n2, 0, sizeof(n2));
    n1.type = SP_TOPO_NODE_ROUTER;
    n2.type = SP_TOPO_NODE_HOST;
    strncpy(n1.hostname, "gw", SP_MAX_HOSTNAME - 1);
    strncpy(n2.hostname, "srv", SP_MAX_HOSTNAME - 1);

    uint32_t id1, id2;
    sp_topo_add_node(&g, &n1, &id1);
    sp_topo_add_node(&g, &n2, &id2);

    uint32_t eid;
    sp_topo_add_edge(&g, id1, id2, SP_TOPO_EDGE_WIRED, 1.0, &eid);

    const char *path = "/tmp/spidermap_test_topo.dot";
    sp_err_t err = sp_topo_export_dot(&g, path);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }

    FILE *f = fopen(path, "r");
    if (!f) { sp_topo_graph_destroy(&g); return 0; }
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);

    if (!strstr(buf, "graph spidermap_topology")) { sp_topo_graph_destroy(&g); return 0; }
    if (!strstr(buf, "node_0")) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

static int test_topo_export_json(void) {
    sp_topo_graph_t g;
    sp_topo_graph_init(&g);

    sp_topo_node_t n1;
    memset(&n1, 0, sizeof(n1));
    n1.type = SP_TOPO_NODE_HOST;
    strncpy(n1.hostname, "testhost", SP_MAX_HOSTNAME - 1);

    uint32_t id;
    sp_topo_add_node(&g, &n1, &id);

    const char *path = "/tmp/spidermap_test_topo.json";
    sp_err_t err = sp_topo_export_json(&g, path);
    if (err != SP_OK) { sp_topo_graph_destroy(&g); return 0; }

    FILE *f = fopen(path, "r");
    if (!f) { sp_topo_graph_destroy(&g); return 0; }
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);

    if (!strstr(buf, "\"nodes\"")) { sp_topo_graph_destroy(&g); return 0; }
    if (!strstr(buf, "\"testhost\"")) { sp_topo_graph_destroy(&g); return 0; }

    sp_topo_graph_destroy(&g);
    return 1;
}

int main(void) {
    printf("=== Plugin & Topology Unit Tests ===\n\n");

    printf("[Plugin Registry]\n");
    TEST(registry_init_destroy);
    TEST(registry_null_args);
    TEST(registry_register_plugin);
    TEST(registry_duplicate);
    TEST(registry_unregister);
    TEST(registry_find);
    TEST(registry_list);
    TEST(registry_list_by_category);

    printf("\n[Plugin Validation]\n");
    TEST(plugin_validate_good);
    TEST(plugin_validate_bad_magic);
    TEST(plugin_validate_bad_version);
    TEST(plugin_validate_null_name);
    TEST(plugin_validate_null_funcs);

    printf("\n[Plugin API]\n");
    TEST(plugin_api_userdata);
    TEST(plugin_api_get_hosts_empty);
    TEST(plugin_api_log);

    printf("\n[Plugin Dependencies]\n");
    TEST(plugin_dep_resolve_no_deps);
    TEST(plugin_dep_resolve_missing);
    TEST(plugin_dep_resolve_found);

    printf("\n[Plugin Strings]\n");
    TEST(plugin_category_str);
    TEST(plugin_state_str);

    printf("\n[Topology Graph]\n");
    TEST(topo_graph_init_destroy);
    TEST(topo_add_node);
    TEST(topo_add_edge);
    TEST(topo_neighbors);
    TEST(topo_shortest_path);
    TEST(topo_shortest_path_no_path);
    TEST(topo_find_by_hostname);
    TEST(topo_remove_node);
    TEST(topo_overflow);

    printf("\n[Topology Strings]\n");
    TEST(topo_node_type_str);
    TEST(topo_edge_type_str);

    printf("\n[Topology Export]\n");
    TEST(topo_export_dot);
    TEST(topo_export_json);

    printf("\n=== Results: %d/%d passed, %d failed ===\n",
           tests_passed, tests_run, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
