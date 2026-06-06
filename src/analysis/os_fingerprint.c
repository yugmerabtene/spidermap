#include "spidermap/fingerprint.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

sp_err_t sp_os_db_init(sp_os_db_t *db) {
    if (!db) return SP_ERR_INVAL;
    memset(db, 0, sizeof(*db));
    return SP_OK;
}

void sp_os_db_destroy(sp_os_db_t *db) {
    if (!db) return;
    memset(db, 0, sizeof(*db));
}

sp_err_t sp_os_db_load(sp_os_db_t *db, const char *path) {
    if (!db || !path) return SP_ERR_INVAL;
    FILE *f = fopen(path, "r");
    if (!f) return SP_ERR_IO;

    char line[SP_FP_MAX_LINE];
    while (fgets(line, sizeof(line), f)) {
        if (db->count >= SP_FP_MAX_ENTRIES) break;

        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '#' || *p == '\0' || *p == '\n') continue;

        sp_os_entry_t *e = &db->entries[db->count];
        memset(e, 0, sizeof(*e));

        char vendor[SP_MAX_OS_NAME] = {0};
        char opts[SP_FP_MAX_OPTIONS] = {0};
        uint8_t ttl_min = 0, ttl_max = 0;
        uint16_t wins[8] = {0};
        int wn = 0;

        int n = sscanf(p, "%255[^|]|%255[^|]|%hhu|%hhu|"
                       "%hu|%hu|%hu|%hu|%hu|%hu|%hu|%hu|%255s",
                       e->os_name, vendor, &ttl_min, &ttl_max,
                       &wins[0], &wins[1], &wins[2], &wins[3],
                       &wins[4], &wins[5], &wins[6], &wins[7],
                       opts);
        if (n < 5) continue;

        strncpy(e->vendor, vendor, sizeof(e->vendor) - 1);
        e->ttl_min = ttl_min;
        e->ttl_max = ttl_max;
        for (int i = 0; i < 8; i++) {
            if (wins[i] > 0) {
                e->window_sizes[e->window_count++] = wins[i];
            }
        }
        strncpy(e->tcp_options_str, opts, sizeof(e->tcp_options_str) - 1);
        db->count++;
    }

    fclose(f);
    db->loaded = true;
    return SP_OK;
}

void sp_os_db_load_builtin(sp_os_db_t *db) {
    if (!db) return;

    static const struct {
        const char *name;
        const char *vendor;
        uint8_t ttl_min, ttl_max;
        uint16_t windows[4];
        size_t win_count;
        const char *opts;
    } builtins[] = {
        {"Linux 5.x",        "Linux",    64, 64, {29200, 64240, 65535, 0}, 3, "MSS,SACK,WS,TS"},
        {"Linux 4.x",        "Linux",    64, 64, {29200, 5792, 14600, 0}, 3, "MSS,SACK,WS,TS"},
        {"Linux 3.x",        "Linux",    64, 64, {29200, 5792, 14480, 0}, 3, "MSS,SACK,WS,TS"},
        {"Linux 2.6",        "Linux",    64, 64, {5792, 14600, 29200, 0}, 3, "MSS,SACK,WS,TS"},
        {"Windows 11",       "Microsoft",128,128,{64240, 8192, 0, 0},       2, "MSS,SACK,WS"},
        {"Windows 10",       "Microsoft",128,128,{8192, 64240, 65535, 0},   3, "MSS,SACK,WS"},
        {"Windows 8.1",      "Microsoft",128,128,{8192, 65535, 0, 0},       2, "MSS,SACK,WS"},
        {"Windows 7",        "Microsoft",128,128,{8192, 65535, 0, 0},       2, "MSS,SACK,WS"},
        {"Windows Server 2019","Microsoft",128,128,{8192, 64240, 0, 0},     2, "MSS,SACK,WS"},
        {"Windows Server 2016","Microsoft",128,128,{8192, 64240, 0, 0},     2, "MSS,SACK,WS"},
        {"Windows XP",       "Microsoft",128,128,{65535, 8192, 0, 0},       2, "MSS,SACK"},
        {"macOS 14 Sonoma",  "Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"macOS 13 Ventura", "Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"macOS 12 Monterey","Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"macOS 11 Big Sur", "Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"macOS 10.15",      "Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"FreeBSD 13",       "FreeBSD",  64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"FreeBSD 12",       "FreeBSD",  64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"OpenBSD 7",        "OpenBSD",  64, 64, {16384, 65535, 0, 0},      2, "MSS,SACK,WS,TS"},
        {"NetBSD 9",         "NetBSD",   64, 64, {32768, 65535, 0, 0},      2, "MSS,SACK,WS"},
        {"Cisco IOS 15",     "Cisco",    255,255,{4128, 16384, 0, 0},       2, "MSS"},
        {"Cisco IOS 12",     "Cisco",    255,255,{4128, 8192, 0, 0},        2, "MSS"},
        {"Cisco ASA",        "Cisco",    255,255,{4128, 32768, 0, 0},       2, "MSS,WS"},
        {"Cisco NX-OS",      "Cisco",    255,255,{32768, 65535, 0, 0},      2, "MSS,WS"},
        {"Juniper JunOS",    "Juniper",  64, 64, {5760, 16384, 0, 0},       2, "MSS,SACK,WS"},
        {"Palo Alto PAN-OS", "Palo Alto",64, 64, {8192, 32768, 0, 0},       2, "MSS,SACK,WS"},
        {"Solaris 11",       "Oracle",   64, 64, {49640, 65535, 0, 0},      2, "MSS,SACK,WS,TS"},
        {"Solaris 10",       "Oracle",   64, 64, {49640, 32768, 0, 0},      2, "MSS,SACK,WS"},
        {"AIX 7",            "IBM",      64, 64, {16384, 32768, 0, 0},      2, "MSS,SACK,WS"},
        {"HP-UX 11",         "HP",       64, 64, {32768, 65535, 0, 0},      2, "MSS,SACK"},
        {"Android 14",       "Google",   64, 64, {29200, 5792, 65535, 0},   3, "MSS,SACK,WS,TS"},
        {"Android 13",       "Google",   64, 64, {29200, 5792, 65535, 0},   3, "MSS,SACK,WS,TS"},
        {"Android 12",       "Google",   64, 64, {29200, 5792, 0, 0},       2, "MSS,SACK,WS,TS"},
        {"iOS 17",           "Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"iOS 16",           "Apple",    64, 64, {65535, 65535, 0, 0},      1, "MSS,SACK,WS,TS"},
        {"VMware ESXi",      "VMware",   64, 64, {32768, 65535, 0, 0},      2, "MSS,SACK,WS"},
        {"Microsoft Hyper-V", "Microsoft",128,128,{64240, 8192, 0, 0},      2, "MSS,SACK,WS"},
    };

    size_t n = sizeof(builtins) / sizeof(builtins[0]);
    for (size_t i = 0; i < n && db->count < SP_FP_MAX_ENTRIES; i++) {
        sp_os_entry_t *e = &db->entries[db->count];
        memset(e, 0, sizeof(*e));
        strncpy(e->os_name, builtins[i].name, sizeof(e->os_name) - 1);
        strncpy(e->vendor, builtins[i].vendor, sizeof(e->vendor) - 1);
        e->ttl_min = builtins[i].ttl_min;
        e->ttl_max = builtins[i].ttl_max;
        e->window_count = builtins[i].win_count;
        for (size_t j = 0; j < builtins[i].win_count; j++) {
            e->window_sizes[j] = builtins[i].windows[j];
        }
        strncpy(e->tcp_options_str, builtins[i].opts, sizeof(e->tcp_options_str) - 1);
        db->count++;
    }

    db->loaded = true;
}

void sp_fingerprint_from_packet(const void *ip_hdr, const void *tcp_hdr,
                                size_t pkt_len,
                                sp_tcp_fingerprint_t *fp) {
    if (!ip_hdr || !tcp_hdr || !fp || pkt_len < 40) return;
    memset(fp, 0, sizeof(*fp));

    const uint8_t *ip = (const uint8_t *)ip_hdr;
    uint8_t ttl = ip[8];
    uint8_t tos = ip[1];
    uint16_t ip_id = (uint16_t)((ip[4] << 8) | ip[5]);
    uint16_t flags_frag = (uint16_t)((ip[6] << 8) | ip[7]);
    bool df = (flags_frag & 0x4000) != 0;

    const uint8_t *tcp = (const uint8_t *)tcp_hdr;
    uint8_t data_offset = (tcp[12] >> 4) * 4;
    uint16_t window = (uint16_t)((tcp[14] << 8) | tcp[15]);

    fp->ttl = ttl;
    fp->window_size = window;
    fp->dont_fragment = df;
    fp->tos = tos;
    fp->ip_id = ip_id;

    if (data_offset > 20 && pkt_len >= 20 + data_offset) {
        const uint8_t *opts = tcp + 20;
        size_t opts_len = data_offset - 20;
        size_t pos = 0;

        while (pos < opts_len && fp->tcp_option_count < SP_FP_MAX_OPTIONS) {
            uint8_t kind = opts[pos];
            if (kind == 0) break;

            sp_tcp_opt_t *opt = &fp->tcp_options[fp->tcp_option_count];
            opt->kind = kind;

            if (kind == 1) {
                opt->length = 1;
                opt->value = 0;
                fp->tcp_option_count++;
                pos++;
                continue;
            }

            if (pos + 1 >= opts_len) break;
            uint8_t olen = opts[pos + 1];
            if (olen < 2 || pos + olen > opts_len) break;
            opt->length = olen;

            if (olen >= 4) {
                opt->value = 0;
                for (uint8_t k = 2; k < olen && k < 6; k++) {
                    opt->value = (opt->value << 8) | opts[pos + k];
                }
            }

            switch (kind) {
                case 2:
                    if (olen >= 4) fp->mss = (uint16_t)opt->value;
                    break;
                case 3:
                    fp->window_scale = (uint8_t)(opt->value & 0xFF);
                    break;
                case 4:
                    fp->sack_ok = true;
                    break;
                case 8:
                    fp->timestamps = true;
                    break;
                default:
                    break;
            }

            fp->tcp_option_count++;
            pos += olen;
        }
    }
}

sp_err_t sp_os_fingerprint_match(const sp_os_db_t *db,
                                 const sp_tcp_fingerprint_t *fp,
                                 sp_os_match_t *matches,
                                 size_t max_matches,
                                 size_t *match_count) {
    if (!db || !fp || !matches || !match_count) return SP_ERR_INVAL;
    *match_count = 0;

    if (!db->loaded || db->count == 0) return SP_ERR_NOTFOUND;

    typedef struct {
        size_t idx;
        float  score;
    } scored_t;

    scored_t scored[SP_FP_MAX_ENTRIES];
    size_t scored_count = 0;

    for (size_t i = 0; i < db->count; i++) {
        const sp_os_entry_t *e = &db->entries[i];
        float score = 0.0f;
        float max_score = 0.0f;

        max_score += 30.0f;
        if (fp->ttl >= e->ttl_min && fp->ttl <= e->ttl_max) {
            score += 30.0f;
        } else {
            int diff;
            if (fp->ttl < e->ttl_min) diff = e->ttl_min - fp->ttl;
            else diff = fp->ttl - e->ttl_max;
            if (diff <= 10) score += 15.0f;
        }

        max_score += 30.0f;
        for (size_t w = 0; w < e->window_count; w++) {
            if (fp->window_size == e->window_sizes[w]) {
                score += 30.0f;
                break;
            }
        }

        max_score += 20.0f;
        if (e->tcp_options_str[0] != '\0') {
            bool has_mss = strstr(e->tcp_options_str, "MSS") != NULL;
            bool has_sack = strstr(e->tcp_options_str, "SACK") != NULL;
            bool has_ws = strstr(e->tcp_options_str, "WS") != NULL;
            bool has_ts = strstr(e->tcp_options_str, "TS") != NULL;

            float opt_score = 0.0f;
            if (has_mss && fp->mss > 0) opt_score += 5.0f;
            if (has_sack && fp->sack_ok) opt_score += 5.0f;
            if (has_ws && fp->window_scale > 0) opt_score += 5.0f;
            if (has_ts && fp->timestamps) opt_score += 5.0f;
            if (!has_mss && fp->mss == 0) opt_score += 5.0f;
            if (!has_sack && !fp->sack_ok) opt_score += 5.0f;
            if (!has_ws && fp->window_scale == 0) opt_score += 5.0f;
            if (!has_ts && !fp->timestamps) opt_score += 5.0f;
            score += opt_score;
        }

        max_score += 10.0f;
        if ((e->ttl_max == 128 || e->ttl_max == 64 || e->ttl_max == 255)) {
            uint8_t expected = e->ttl_max;
            if (fp->ttl <= expected && fp->ttl >= expected - 30) {
                score += 10.0f;
            }
        }

        max_score += 10.0f;
        if (e->ttl_max <= 128) {
            if (!fp->dont_fragment) score += 5.0f;
        } else {
            if (fp->dont_fragment) score += 5.0f;
        }
        score += 5.0f;

        float pct = max_score > 0 ? (score / max_score) * 100.0f : 0.0f;
        if (pct > 0.0f && scored_count < SP_FP_MAX_ENTRIES) {
            scored[scored_count].idx = i;
            scored[scored_count].score = pct;
            scored_count++;
        }
    }

    for (size_t i = 0; i + 1 < scored_count; i++) {
        for (size_t j = i + 1; j < scored_count; j++) {
            if (scored[j].score > scored[i].score) {
                scored_t tmp = scored[i];
                scored[i] = scored[j];
                scored[j] = tmp;
            }
        }
    }

    size_t count = scored_count < max_matches ? scored_count : max_matches;
    for (size_t i = 0; i < count; i++) {
        const sp_os_entry_t *e = &db->entries[scored[i].idx];
        sp_os_match_t *m = &matches[i];
        strncpy(m->os_name, e->os_name, sizeof(m->os_name) - 1);
        strncpy(m->vendor, e->vendor, sizeof(m->vendor) - 1);
        m->accuracy = scored[i].score;
    }
    *match_count = count;

    return SP_OK;
}
