#include "spidermap/output.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <arpa/inet.h>

static void csv_escape(FILE *fp, const char *s)
{
    if (!s || !*s) {
        return;
    }

    bool needs_quote = false;
    for (const char *p = s; *p; p++) {
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') {
            needs_quote = true;
            break;
        }
    }

    if (needs_quote) {
        fputc('"', fp);
        for (const char *p = s; *p; p++) {
            if (*p == '"') fputs("\"\"", fp);
            else fputc(*p, fp);
        }
        fputc('"', fp);
    } else {
        fputs(s, fp);
    }
}

static const char *addr_to_str_csv(const sp_addr_t *a)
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

sp_err_t sp_output_csv_write_header(sp_output_writer_t *out,
                                    const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;
    (void)result;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    fputs("ip,hostname,port,protocol,state,service,product,version\n", fp);

    out->header_written = true;
    out->host_count = 0;
    out->port_count = 0;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_csv_write_host(sp_output_writer_t *out,
                                  const sp_host_result_t *host)
{
    if (!out || !out->fp || !host) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    const char *ip = addr_to_str_csv(&host->addr);

    for (size_t i = 0; i < host->port_count; i++) {
        const sp_port_result_t *p = &host->ports[i];

        csv_escape(fp, ip);
        fputc(',', fp);

        csv_escape(fp, host->hostname);
        fputc(',', fp);

        fprintf(fp, "%u,", p->port);

        csv_escape(fp, sp_proto_str(p->proto));
        fputc(',', fp);

        csv_escape(fp, sp_port_state_str(p->state));
        fputc(',', fp);

        csv_escape(fp, p->service);
        fputc(',', fp);

        csv_escape(fp, p->product);
        fputc(',', fp);

        csv_escape(fp, p->version);
        fputc('\n', fp);

        out->port_count++;
    }

    out->host_count++;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_csv_write_footer(sp_output_writer_t *out,
                                    const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;
    (void)result;

    pthread_mutex_lock(&out->lock);
    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}
