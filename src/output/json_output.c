#include "spidermap/output.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>

#define JSON_INDENT "  "

static void json_indent(FILE *fp, int depth, sp_json_style_t style)
{
    if (style == SP_JSON_COMPACT) return;
    for (int i = 0; i < depth; i++)
        fputs(JSON_INDENT, fp);
}

static void json_newline(FILE *fp, sp_json_style_t style)
{
    if (style == SP_JSON_COMPACT) return;
    fputc('\n', fp);
}

static void json_write_string(FILE *fp, const char *s)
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

static const char *ip_to_str(uint32_t addr)
{
    static __thread char buf[INET_ADDRSTRLEN];
    struct in_addr ia;
    ia.s_addr = htonl(addr);
    inet_ntop(AF_INET, &ia, buf, sizeof(buf));
    return buf;
}

static const char *addr_to_str(const sp_addr_t *a)
{
    static __thread char buf[INET6_ADDRSTRLEN];
    if (a->family == AF_INET) {
        uint32_t addr = ntohl(a->sa.v4.sin_addr.s_addr);
        struct in_addr ia;
        ia.s_addr = htonl(addr);
        inet_ntop(AF_INET, &ia, buf, sizeof(buf));
    } else if (a->family == AF_INET6) {
        inet_ntop(AF_INET6, &a->sa.v6.sin6_addr, buf, sizeof(buf));
    } else {
        snprintf(buf, sizeof(buf), "0.0.0.0");
    }
    return buf;
}

static void json_write_port(FILE *fp, const sp_port_result_t *p,
                            int depth, sp_json_style_t style)
{
    json_indent(fp, depth, style);
    fputs("{", fp);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"port\": %u,", p->port);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"protocol\": ");
    json_write_string(fp, sp_proto_str(p->proto));
    fputs(",", fp);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"state\": ");
    json_write_string(fp, sp_port_state_str(p->state));
    fputs(",", fp);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"service\": ");
    json_write_string(fp, p->service);
    fputs(",", fp);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"product\": ");
    json_write_string(fp, p->product);
    fputs(",", fp);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"version\": ");
    json_write_string(fp, p->version);
    fputs(",", fp);
    json_newline(fp, style);

    if (p->banner[0]) {
        json_indent(fp, depth + 1, style);
        fprintf(fp, "\"banner\": ");
        json_write_string(fp, p->banner);
        fputs(",", fp);
        json_newline(fp, style);
    }

    if (p->extra[0]) {
        json_indent(fp, depth + 1, style);
        fprintf(fp, "\"extra\": ");
        json_write_string(fp, p->extra);
        fputs(",", fp);
        json_newline(fp, style);
    }

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"confidence\": %.2f,", (double)p->confidence);
    json_newline(fp, style);

    json_indent(fp, depth + 1, style);
    fprintf(fp, "\"ttl\": %u", p->ttl);
    json_newline(fp, style);

    json_indent(fp, depth, style);
    fputs("}", fp);
}

sp_err_t sp_output_json_write_header(sp_output_writer_t *out,
                                     const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    fputs("{", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fprintf(fp, "\"scanner\": ");
    json_write_string(fp, "spidermap");
    fputs(",", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fprintf(fp, "\"version\": ");
    json_write_string(fp, result->scanner_version[0] ?
                      result->scanner_version : SP_VERSION_STRING);
    fputs(",", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fprintf(fp, "\"start_time\": %ld,", (long)result->start_time);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fprintf(fp, "\"scan_type\": ");
    json_write_string(fp, sp_scan_type_str(result->scan_type));
    fputs(",", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fprintf(fp, "\"command_line\": ");
    json_write_string(fp, result->command_line);
    fputs(",", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fprintf(fp, "\"hosts\": [");
    json_newline(fp, out->json_style);

    out->header_written = true;
    out->first_host = true;
    out->host_count = 0;
    out->port_count = 0;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_json_write_host(sp_output_writer_t *out,
                                   const sp_host_result_t *host)
{
    if (!out || !out->fp || !host) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;

    if (!out->first_host) {
        fputs(",", fp);
        json_newline(fp, out->json_style);
    }
    out->first_host = false;

    json_indent(fp, 2, out->json_style);
    fputs("{", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 3, out->json_style);
    fprintf(fp, "\"address\": ");
    json_write_string(fp, addr_to_str(&host->addr));
    fputs(",", fp);
    json_newline(fp, out->json_style);

    if (host->hostname[0]) {
        json_indent(fp, 3, out->json_style);
        fprintf(fp, "\"hostname\": ");
        json_write_string(fp, host->hostname);
        fputs(",", fp);
        json_newline(fp, out->json_style);
    }

    json_indent(fp, 3, out->json_style);
    fprintf(fp, "\"state\": ");
    json_write_string(fp, sp_host_state_str(host->state));
    fputs(",", fp);
    json_newline(fp, out->json_style);

    if (host->os_name[0]) {
        json_indent(fp, 3, out->json_style);
        fputs("\"os\": {", fp);
        json_newline(fp, out->json_style);

        json_indent(fp, 4, out->json_style);
        fprintf(fp, "\"name\": ");
        json_write_string(fp, host->os_name);
        fputs(",", fp);
        json_newline(fp, out->json_style);

        json_indent(fp, 4, out->json_style);
        fprintf(fp, "\"vendor\": ");
        json_write_string(fp, host->os_vendor);
        fputs(",", fp);
        json_newline(fp, out->json_style);

        json_indent(fp, 4, out->json_style);
        fprintf(fp, "\"accuracy\": %.1f", (double)host->os_accuracy);
        json_newline(fp, out->json_style);

        json_indent(fp, 3, out->json_style);
        fputs("},", fp);
        json_newline(fp, out->json_style);
    }

    json_indent(fp, 3, out->json_style);
    fprintf(fp, "\"ports\": [");
    json_newline(fp, out->json_style);

    for (size_t i = 0; i < host->port_count; i++) {
        if (i > 0) {
            fputs(",", fp);
            json_newline(fp, out->json_style);
        }
        json_write_port(fp, &host->ports[i], 4, out->json_style);
        out->port_count++;
    }

    json_newline(fp, out->json_style);
    json_indent(fp, 3, out->json_style);
    fputs("]", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 3, out->json_style);
    fprintf(fp, "\"scan_time_us\": %ld", (long)host->scan_time_us);
    json_newline(fp, out->json_style);

    json_indent(fp, 2, out->json_style);
    fputs("}", fp);

    out->host_count++;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_json_write_footer(sp_output_writer_t *out,
                                     const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    json_newline(fp, out->json_style);
    json_indent(fp, 1, out->json_style);
    fputs("],", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fputs("\"stats\": {", fp);
    json_newline(fp, out->json_style);

    json_indent(fp, 2, out->json_style);
    fprintf(fp, "\"end_time\": %ld,", (long)result->end_time);
    json_newline(fp, out->json_style);

    json_indent(fp, 2, out->json_style);
    fprintf(fp, "\"hosts_scanned\": %zu,", result->host_count);
    json_newline(fp, out->json_style);

    json_indent(fp, 2, out->json_style);
    fprintf(fp, "\"packets_sent\": %lu,", (unsigned long)result->packets_sent);
    json_newline(fp, out->json_style);

    json_indent(fp, 2, out->json_style);
    fprintf(fp, "\"packets_received\": %lu,",
            (unsigned long)result->packets_received);
    json_newline(fp, out->json_style);

    json_indent(fp, 2, out->json_style);
    fprintf(fp, "\"avg_pps\": %.2f", result->avg_pps);
    json_newline(fp, out->json_style);

    json_indent(fp, 1, out->json_style);
    fputs("}", fp);
    json_newline(fp, out->json_style);

    fputs("}", fp);
    json_newline(fp, out->json_style);

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_create(sp_output_writer_t **out, sp_output_format_t fmt,
                          const char *path)
{
    if (!out || !path) return SP_ERR_INVAL;
    if (fmt >= SP_OUT_COUNT) return SP_ERR_INVAL;

    sp_output_writer_t *w = calloc(1, sizeof(sp_output_writer_t));
    if (!w) return SP_ERR_NOMEM;

    w->fp = fopen(path, "w");
    if (!w->fp) {
        free(w);
        return SP_ERR_IO;
    }
    w->owns_fp = true;
    w->format = fmt;
    w->json_style = SP_JSON_PRETTY;
    w->first_host = true;
    w->color = false;
    pthread_mutex_init(&w->lock, NULL);

    *out = w;
    return SP_OK;
}

sp_err_t sp_output_create_fp(sp_output_writer_t **out, sp_output_format_t fmt,
                             FILE *fp)
{
    if (!out || !fp) return SP_ERR_INVAL;
    if (fmt >= SP_OUT_COUNT) return SP_ERR_INVAL;

    sp_output_writer_t *w = calloc(1, sizeof(sp_output_writer_t));
    if (!w) return SP_ERR_NOMEM;

    w->fp = fp;
    w->owns_fp = false;
    w->format = fmt;
    w->json_style = SP_JSON_PRETTY;
    w->first_host = true;
    w->color = false;
    pthread_mutex_init(&w->lock, NULL);

    *out = w;
    return SP_OK;
}

sp_err_t sp_output_set_json_style(sp_output_writer_t *out, sp_json_style_t style)
{
    if (!out) return SP_ERR_INVAL;
    out->json_style = style;
    return SP_OK;
}

sp_err_t sp_output_set_color(sp_output_writer_t *out, bool enable)
{
    if (!out) return SP_ERR_INVAL;
    out->color = enable;
    return SP_OK;
}

sp_err_t sp_output_write_header(sp_output_writer_t *out,
                                const sp_scan_result_t *result)
{
    if (!out || !result) return SP_ERR_INVAL;

    switch (out->format) {
        case SP_OUT_JSON:  return sp_output_json_write_header(out, result);
        case SP_OUT_XML:   return sp_output_xml_write_header(out, result);
        case SP_OUT_CSV:   return sp_output_csv_write_header(out, result);
        case SP_OUT_TEXT:  return sp_output_text_write_header(out, result);
        case SP_OUT_NDJSON: return SP_OK;
        default: return SP_ERR_INVAL;
    }
}

sp_err_t sp_output_write_host(sp_output_writer_t *out,
                              const sp_host_result_t *host)
{
    if (!out || !host) return SP_ERR_INVAL;

    switch (out->format) {
        case SP_OUT_JSON:  return sp_output_json_write_host(out, host);
        case SP_OUT_XML:   return sp_output_xml_write_host(out, host);
        case SP_OUT_CSV:   return sp_output_csv_write_host(out, host);
        case SP_OUT_TEXT:  return sp_output_text_write_host(out, host);
        case SP_OUT_NDJSON:return sp_output_ndjson_write_host(out, host);
        default: return SP_ERR_INVAL;
    }
}

sp_err_t sp_output_write_footer(sp_output_writer_t *out,
                                const sp_scan_result_t *result)
{
    if (!out || !result) return SP_ERR_INVAL;

    switch (out->format) {
        case SP_OUT_JSON:  return sp_output_json_write_footer(out, result);
        case SP_OUT_XML:   return sp_output_xml_write_footer(out, result);
        case SP_OUT_CSV:   return sp_output_csv_write_footer(out, result);
        case SP_OUT_TEXT:  return sp_output_text_write_footer(out, result);
        case SP_OUT_NDJSON:return SP_OK;
        default: return SP_ERR_INVAL;
    }
}

sp_err_t sp_output_write_result(sp_output_writer_t *out,
                                const sp_scan_result_t *result)
{
    if (!out || !result) return SP_ERR_INVAL;

    sp_err_t err = sp_output_write_header(out, result);
    if (err != SP_OK) return err;

    for (size_t i = 0; i < result->host_count; i++) {
        err = sp_output_write_host(out, &result->hosts[i]);
        if (err != SP_OK) return err;
    }

    return sp_output_write_footer(out, result);
}

sp_err_t sp_output_flush(sp_output_writer_t *out)
{
    if (!out || !out->fp) return SP_ERR_INVAL;
    pthread_mutex_lock(&out->lock);
    fflush(out->fp);
    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

void sp_output_destroy(sp_output_writer_t *out)
{
    if (!out) return;
    if (out->owns_fp && out->fp) {
        fflush(out->fp);
        fclose(out->fp);
    }
    pthread_mutex_destroy(&out->lock);
    free(out);
}
