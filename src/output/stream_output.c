#include "spidermap/output.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <arpa/inet.h>

static void ndjson_write_string(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (!s) {
        fputs("\"", fp);
        return;
    }
    for (const char *p = s; *p; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp);  break;
            case '\f': fputs("\\f", fp);  break;
            case '\n': fputs("\\n", fp);  break;
            case '\r': fputs("\\r", fp);  break;
            case '\t': fputs("\\t", fp);  break;
            default:
                if ((unsigned char)*p < 0x20)
                    fprintf(fp, "\\u%04x", (unsigned char)*p);
                else
                    fputc(*p, fp);
                break;
        }
    }
    fputc('"', fp);
}

static const char *addr_to_str_ndjson(const sp_addr_t *a)
{
    static __thread char buf[INET6_ADDRSTRLEN];
    if (a->family == AF_INET) {
        inet_ntop(AF_INET, &a->sa.v4.sin_addr, buf, sizeof(buf));
    } else if (a->family == AF_INET6) {
        inet_ntop(AF_INET6, &a->sa.v6.sin6_addr, buf, sizeof(buf));
    } else {
        snprintf(buf, sizeof(buf), "0.0.0.0");
    }
    return buf;
}

sp_err_t sp_output_ndjson_write_host(sp_output_writer_t *out,
                                     const sp_host_result_t *host)
{
    if (!out || !out->fp || !host) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;

    fputs("{\"type\":\"host\"", fp);
    fprintf(fp, ",\"address\":\"%s\"", addr_to_str_ndjson(&host->addr));

    if (host->hostname[0]) {
        fputs(",\"hostname\":", fp);
        ndjson_write_string(fp, host->hostname);
    }

    fprintf(fp, ",\"state\":\"%s\"", sp_host_state_str(host->state));

    if (host->os_name[0]) {
        fputs(",\"os\":{", fp);
        fputs("\"name\":", fp);
        ndjson_write_string(fp, host->os_name);
        fputs(",\"vendor\":", fp);
        ndjson_write_string(fp, host->os_vendor);
        fprintf(fp, ",\"accuracy\":%.1f}", (double)host->os_accuracy);
    }

    fputs(",\"ports\":[", fp);

    for (size_t i = 0; i < host->port_count; i++) {
        const sp_port_result_t *p = &host->ports[i];

        if (i > 0) fputc(',', fp);

        fprintf(fp, "{\"port\":%u", p->port);
        fprintf(fp, ",\"protocol\":\"%s\"", sp_proto_str(p->proto));
        fprintf(fp, ",\"state\":\"%s\"", sp_port_state_str(p->state));

        if (p->service[0]) {
            fputs(",\"service\":", fp);
            ndjson_write_string(fp, p->service);
        }
        if (p->product[0]) {
            fputs(",\"product\":", fp);
            ndjson_write_string(fp, p->product);
        }
        if (p->version[0]) {
            fputs(",\"version\":", fp);
            ndjson_write_string(fp, p->version);
        }
        if (p->banner[0]) {
            fputs(",\"banner\":", fp);
            ndjson_write_string(fp, p->banner);
        }

        fprintf(fp, ",\"ttl\":%u", p->ttl);
        fputc('}', fp);
    }

    fputs("]", fp);
    fprintf(fp, ",\"scan_time_us\":%ld", (long)host->scan_time_us);
    fputs("}\n", fp);

    fflush(fp);

    out->host_count++;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_ndjson_write_scan(sp_output_writer_t *out,
                                     const sp_scan_result_t *result)
{
    if (!out || !out->fp || !result) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;

    fputs("{\"type\":\"scan\"", fp);
    fprintf(fp, ",\"scanner\":\"spidermap\"");
    fputs(",\"version\":", fp);
    ndjson_write_string(fp, result->scanner_version[0] ?
                        result->scanner_version : SP_VERSION_STRING);
    fprintf(fp, ",\"start_time\":%ld", (long)result->start_time);
    fprintf(fp, ",\"end_time\":%ld", (long)result->end_time);
    fprintf(fp, ",\"scan_type\":\"%s\"", sp_scan_type_str(result->scan_type));
    fprintf(fp, ",\"hosts_scanned\":%zu", result->host_count);
    fprintf(fp, ",\"packets_sent\":%lu", (unsigned long)result->packets_sent);
    fprintf(fp, ",\"packets_received\":%lu",
            (unsigned long)result->packets_received);
    fprintf(fp, ",\"avg_pps\":%.2f", result->avg_pps);
    fputs("}\n", fp);

    fflush(fp);

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}
