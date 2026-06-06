#include "spidermap/service.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <fnmatch.h>

sp_err_t sp_service_db_init(sp_service_db_t *db) {
    if (!db) return SP_ERR_INVAL;
    memset(db, 0, sizeof(*db));
    db->capacity = 64;
    db->sigs = calloc(db->capacity, sizeof(sp_service_sig_t));
    if (!db->sigs) return SP_ERR_NOMEM;
    db->count = 0;
    db->loaded = false;
    return SP_OK;
}

void sp_service_db_destroy(sp_service_db_t *db) {
    if (!db) return;
    free(db->sigs);
    db->sigs = NULL;
    db->count = 0;
    db->capacity = 0;
    db->loaded = false;
}

static sp_err_t sp_service_db_add(sp_service_db_t *db, const sp_service_sig_t *sig) {
    if (db->count >= db->capacity) {
        size_t new_cap = db->capacity * 2;
        if (new_cap > SP_SERVICE_MAX_SIGNATURES) new_cap = SP_SERVICE_MAX_SIGNATURES;
        if (db->count >= new_cap) return SP_ERR_OVERFLOW;
        sp_service_sig_t *tmp = realloc(db->sigs, new_cap * sizeof(sp_service_sig_t));
        if (!tmp) return SP_ERR_NOMEM;
        db->sigs = tmp;
        db->capacity = new_cap;
    }
    memcpy(&db->sigs[db->count++], sig, sizeof(sp_service_sig_t));
    return SP_OK;
}

sp_err_t sp_service_db_load(sp_service_db_t *db, const char *path) {
    if (!db || !path) return SP_ERR_INVAL;
    FILE *f = fopen(path, "r");
    if (!f) return SP_ERR_IO;

    char line[SP_SERVICE_MAX_LINE];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '#' || *p == '\0' || *p == '\n') continue;

        char service[SP_MAX_SERVICE_NAME] = {0};
        char port_str[16] = {0};
        char pattern[SP_SERVICE_MAX_PATTERN] = {0};
        char product_pat[SP_SERVICE_MAX_PRODUCT] = {0};
        char version_pat[SP_SERVICE_MAX_VERSION] = {0};

        int n = sscanf(p, "%127s %15s %255s %127s %127s",
                       service, port_str, pattern, product_pat, version_pat);
        if (n < 3) continue;

        sp_service_sig_t sig;
        memset(&sig, 0, sizeof(sig));
        strncpy(sig.service, service, sizeof(sig.service) - 1);
        sig.port = (uint16_t)atoi(port_str);
        strncpy(sig.pattern, pattern, sizeof(sig.pattern) - 1);
        strncpy(sig.product_pattern, product_pat, sizeof(sig.product_pattern) - 1);
        strncpy(sig.version_pattern, version_pat, sizeof(sig.version_pattern) - 1);

        sp_service_db_add(db, &sig);
    }

    fclose(f);
    db->loaded = true;
    return SP_OK;
}

void sp_service_db_load_builtin(sp_service_db_t *db) {
    if (!db) return;

    static const struct {
        const char *service;
        uint16_t    port;
        const char *pattern;
        const char *product;
        const char *version;
    } builtin[] = {
        {"http",       80,    "^HTTP/",           "",             ""},
        {"http",       8080,  "^HTTP/",           "",             ""},
        {"http",       8000,  "^HTTP/",           "",             ""},
        {"http",       8443,  "^HTTP/",           "",             ""},
        {"http",       8888,  "^HTTP/",           "",             ""},
        {"http",       443,   "^HTTP/",           "",             ""},
        {"ssh",        22,    "^SSH-",            "OpenSSH",      ""},
        {"ftp",        21,    "^220",             "",             ""},
        {"ftp",        21,    "^220.*FTP",        "",             ""},
        {"smtp",       25,    "^220.*SMTP",       "",             ""},
        {"smtp",       587,   "^220.*SMTP",       "",             ""},
        {"pop3",       110,   "^\\+OK",           "",             ""},
        {"pop3",       995,   "^\\+OK",           "",             ""},
        {"imap",       143,   "^\\* OK",          "",             ""},
        {"imap",       993,   "^\\* OK",          "",             ""},
        {"dns",        53,    "",                 "DNS",          ""},
        {"telnet",     23,    "",                 "Telnet",       ""},
        {"mysql",      3306, "",                 "MySQL",        ""},
        {"postgresql", 5432, "",                 "PostgreSQL",   ""},
        {"redis",      6379, "^-ERR|^\\+PONG|^\\+OK", "Redis",  ""},
        {"mongodb",    27017,"",                 "MongoDB",      ""},
        {"memcached",  11211,"",                 "Memcached",    ""},
        {"vnc",        5900, "^RFB",             "VNC",          ""},
        {"vnc",        5901, "^RFB",             "VNC",          ""},
        {"rdp",        3389, "",                 "RDP",          ""},
        {"smb",        445,  "",                 "SMB",          ""},
        {"netbios",    139,  "",                 "NetBIOS",      ""},
        {"ldap",       389,  "",                 "LDAP",         ""},
        {"ldaps",      636,  "",                 "LDAPS",        ""},
        {"snmp",       161,  "",                 "SNMP",         ""},
        {"ntp",        123,  "",                 "NTP",          ""},
        {"dhcp",       67,   "",                 "DHCP",         ""},
        {"tftp",       69,   "",                 "TFTP",         ""},
        {"syslog",     514,  "",                 "Syslog",       ""},
        {"sip",        5060, "^SIP/",            "SIP",          ""},
        {"rtsp",       554,  "^RTSP/",           "RTSP",         ""},
        {"irc",        6667, "^:",               "IRC",          ""},
        {"nntp",       119,  "^200",             "NNTP",         ""},
        {"gopher",     70,   "",                 "Gopher",       ""},
        {"kerberos",   88,   "",                 "Kerberos",     ""},
        {"nfs",        2049, "",                 "NFS",          ""},
        {"rpcbind",    111,  "",                 "rpcbind",      ""},
        {"cups",       631,  "^HTTP/",           "CUPS",         ""},
        {"x11",        6000, "",                 "X11",          ""},
        {"elasticsearch",9200,"^\\{.*version",   "Elasticsearch",""},
        {"kafka",      9092, "",                 "Kafka",        ""},
        {"zookeeper",  2181, "",                 "ZooKeeper",    ""},
        {"rabbitmq",   5672, "",                 "RabbitMQ",     ""},
        {"amqp",       5672, "^AMQP",            "AMQP",         ""},
        {"mqtt",       1883, "",                 "MQTT",         ""},
        {"coap",       5683, "",                 "CoAP",         ""},
        {"stun",       3478, "",                 "STUN",         ""},
        {"turn",       5349, "",                 "TURN",         ""},
        {"xmpp",       5222, "^<?xml",           "XMPP",         ""},
        {"xmpp",       5269, "^<?xml",           "XMPP",         ""},
        {"bgp",        179,  "",                 "BGP",          ""},
        {"ospf",       89,   "",                 "OSPF",         ""},
        {"rsvp",       1698, "",                 "RSVP",         ""},
        {"ipsec",      500,  "",                 "IPsec",        ""},
        {"l2tp",       1701, "",                 "L2TP",         ""},
        {"pptp",       1723, "",                 "PPTP",         ""},
        {"openvpn",    1194, "",                 "OpenVPN",      ""},
        {"wireguard",  51820,"",                 "WireGuard",    ""},
        {"tor",        9001, "",                 "Tor",          ""},
        {"i2p",        4444, "",                 "I2P",          ""},
        {"rmi",        1099, "",                 "Java RMI",     ""},
        {"jmx",        9010, "",                 "JMX",          ""},
        {"cassandra",  9042, "",                 "Cassandra",    ""},
        {"couchdb",    5984, "^\\{.*couchdb",    "CouchDB",      ""},
        {"influxdb",   8086, "^\\{.*influxdb",   "InfluxDB",     ""},
        {"prometheus", 9090, "^HTTP/",           "Prometheus",   ""},
        {"grafana",    3000, "^HTTP/",           "Grafana",      ""},
        {"kibana",     5601, "^HTTP/",           "Kibana",       ""},
        {"jenkins",    8080, "^HTTP/.*Jenkins",  "Jenkins",      ""},
        {"docker",     2375, "",                 "Docker",       ""},
        {"docker-tls", 2376, "",                 "Docker TLS",   ""},
        {"kubernetes", 10250,"",                 "Kubernetes",   ""},
        {"etcd",       2379, "",                 "etcd",         ""},
        {"consul",     8500, "^HTTP/",           "Consul",       ""},
        {"vault",      8200, "^HTTP/",           "Vault",        ""},
        {"hadoop-nn",  8020, "",                 "Hadoop",       ""},
        {"hadoop-web", 50070,"^HTTP/",           "Hadoop",       ""},
        {"spark",      8080, "^HTTP/.*Spark",    "Apache Spark", ""},
        {"weblogic",   7001, "^HTTP/",           "WebLogic",     ""},
        {"websphere",  9080, "^HTTP/",           "WebSphere",    ""},
        {"tomcat",     8080, "^HTTP/.*Tomcat",   "Tomcat",       ""},
        {"jetty",      8080, "^HTTP/.*Jetty",    "Jetty",        ""},
        {"nginx",      80,   "^HTTP/.*nginx",    "nginx",        ""},
        {"apache",     80,   "^HTTP/.*Apache",   "Apache",       ""},
        {"iis",        80,   "^HTTP/.*IIS",      "IIS",          ""},
        {"asterisk",   5060, "^SIP/.*Asterisk",  "Asterisk",     ""},
        {"freeswitch", 5060, "^SIP/.*FreeSWITCH","FreeSWITCH",   ""},
        {"winrm",      5985, "",                 "WinRM",        ""},
        {"winrm-ssl",  5986, "",                 "WinRM SSL",    ""},
        {"wsd",        3702, "",                 "WS-Discovery", ""},
        {"ssdp",       1900, "",                 "SSDP/UPnP",    ""},
        {"mdns",       5353, "",                 "mDNS",         ""},
        {"netbios-ns", 137,  "",                 "NetBIOS NS",   ""},
        {"netbios-dgm",138,  "",                 "NetBIOS DGM",  ""},
        {"sql-server", 1433, "",                 "MSSQL",        ""},
        {"oracle",     1521, "",                 "Oracle DB",    ""},
        {"db2",        50000,"",                 "DB2",          ""},
        {"informix",   9088, "",                 "Informix",     ""},
        {"sybase",     5000, "",                 "Sybase",       ""},
        {"progress",   2093, "",                 "Progress",     ""},
        {"filemaker",  5003, "",                 "FileMaker",    ""},
        {"distcc",     3632, "",                 "distcc",       ""},
        {"quake",      27960,"",                 "Quake",        ""},
        {"source-rcon",27015,"",                 "Source RCON",  ""},
        {"minecraft",  25565,"",                 "Minecraft",    ""},
    };

    size_t n = sizeof(builtin) / sizeof(builtin[0]);
    for (size_t i = 0; i < n; i++) {
        sp_service_sig_t sig;
        memset(&sig, 0, sizeof(sig));
        strncpy(sig.service, builtin[i].service, sizeof(sig.service) - 1);
        sig.port = builtin[i].port;
        strncpy(sig.pattern, builtin[i].pattern, sizeof(sig.pattern) - 1);
        strncpy(sig.product_pattern, builtin[i].product, sizeof(sig.product_pattern) - 1);
        strncpy(sig.version_pattern, builtin[i].version, sizeof(sig.version_pattern) - 1);
        sp_service_db_add(db, &sig);
    }

    db->loaded = true;
}

int sp_service_match_pattern(const char *pattern, const char *text) {
    if (!pattern || !text) return 0;
    if (pattern[0] == '\0') return 1;

    if (pattern[0] == '^') {
        const char *pat = pattern + 1;
        size_t plen = strlen(pat);

        if (plen == 0) return 1;

        if (pat[plen - 1] == '$') {
            size_t tlen = strlen(text);
            if (tlen != plen - 1) return 0;
            return strncmp(text, pat, plen - 1) == 0 ? 1 : 0;
        }

        return strncmp(text, pat, plen) == 0 ? 1 : 0;
    }

    if (strchr(pattern, '*') || strchr(pattern, '?') || strchr(pattern, '[')) {
        return fnmatch(pattern, text, 0) == 0 ? 1 : 0;
    }

    return strstr(text, pattern) != NULL ? 1 : 0;
}

sp_err_t sp_service_extract_field(const char *pattern, const char *text,
                                 char *out, size_t out_sz) {
    if (!pattern || !text || !out || out_sz == 0) return SP_ERR_INVAL;
    out[0] = '\0';

    const char *paren = strchr(pattern, '(');
    if (!paren) return SP_ERR_NOTFOUND;

    const char *end_paren = strchr(paren, ')');
    if (!end_paren) return SP_ERR_NOTFOUND;

    size_t prefix_len = (size_t)(paren - pattern);
    size_t capture_len = (size_t)(end_paren - paren - 1);

    const char *match_start;
    if (prefix_len > 0 && pattern[0] == '^') {
        if (strncmp(text, pattern + 1, prefix_len - 1) != 0)
            return SP_ERR_NOTFOUND;
        match_start = text + prefix_len - 1;
    } else if (prefix_len > 0) {
        match_start = strstr(text, pattern);
        if (!match_start) return SP_ERR_NOTFOUND;
        match_start += prefix_len;
    } else {
        match_start = text;
    }

    size_t copy_len = capture_len < out_sz - 1 ? capture_len : out_sz - 1;
    size_t avail = strlen(match_start);
    if (copy_len > avail) copy_len = avail;

    size_t i = 0, j = 0;
    while (i < capture_len && j < out_sz - 1 && match_start[i] != '\0') {
        if (paren[i + 1] == '[' && i + 1 < capture_len) {
            const char *cb = strchr(&paren[i + 1], ']');
            if (cb && cb < end_paren) {
                i = (size_t)(cb - paren);
                continue;
            }
        }
        if (paren[i + 1] == '.' && i + 2 < capture_len && paren[i + 2] == '*') {
            while (match_start[j] != '\0' && j < out_sz - 1) {
                bool at_end = false;
                if (i + 3 < capture_len) {
                    if (match_start[j] == paren[i + 3]) {
                        at_end = true;
                    }
                } else {
                    break;
                }
                if (at_end) break;
                out[j] = match_start[j];
                j++;
            }
            i += 3;
            continue;
        }
        if (paren[i + 1] == '.' && i + 2 < capture_len && paren[i + 2] == '+') {
            while (match_start[j] != '\0' && j < out_sz - 1) {
                bool at_end = false;
                if (i + 3 < capture_len) {
                    if (match_start[j] == paren[i + 3]) {
                        at_end = true;
                    }
                } else {
                    break;
                }
                if (at_end) break;
                out[j] = match_start[j];
                j++;
            }
            i += 3;
            continue;
        }
        if (paren[i + 1] == '.') {
            out[j] = match_start[j];
            j++;
            i++;
            continue;
        }
        if (paren[i + 1] == '\\') {
            i++;
        }
        out[j] = match_start[j];
        j++;
        i++;
    }
    out[j] = '\0';

    (void)copy_len;
    return j > 0 ? SP_OK : SP_ERR_NOTFOUND;
}

sp_err_t sp_service_detect(const sp_service_db_t *db,
                           uint16_t port,
                           const char *banner,
                           sp_service_match_t *match) {
    if (!db || !match) return SP_ERR_INVAL;
    if (!banner) return SP_ERR_INVAL;

    memset(match, 0, sizeof(*match));
    match->confidence = 0;

    if (!db->loaded || db->count == 0) {
        snprintf(match->service, sizeof(match->service), "unknown");
        return SP_OK;
    }

    int best_confidence = -1;
    size_t best_idx = 0;
    bool found = false;

    for (size_t i = 0; i < db->count; i++) {
        const sp_service_sig_t *sig = &db->sigs[i];
        int confidence = 0;

        if (sig->port == port) confidence += 3;

        if (sig->pattern[0] != '\0') {
            if (sp_service_match_pattern(sig->pattern, banner)) {
                confidence += 5;
            } else {
                continue;
            }
        }

        if (confidence > best_confidence) {
            best_confidence = confidence;
            best_idx = i;
            found = true;
        }
    }

    if (!found) {
        snprintf(match->service, sizeof(match->service), "unknown");
        match->confidence = 0;
        return SP_OK;
    }

    const sp_service_sig_t *best = &db->sigs[best_idx];
    strncpy(match->service, best->service, sizeof(match->service) - 1);
    match->confidence = best_confidence;
    if (match->confidence > SP_SERVICE_CONFIDENCE_MAX)
        match->confidence = SP_SERVICE_CONFIDENCE_MAX;

    if (best->product_pattern[0] != '\0') {
        if (sp_service_match_pattern(best->product_pattern, banner)) {
            char *slash = strstr(banner, best->product_pattern);
            if (slash) {
                strncpy(match->product, best->product_pattern,
                        sizeof(match->product) - 1);
            }
        }
    }

    if (best->version_pattern[0] != '\0') {
        sp_service_extract_field(best->version_pattern, banner,
                                match->version, sizeof(match->version));
    }

    return SP_OK;
}
