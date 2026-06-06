#include "spidermap/output.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <unistd.h>

#define ANSI_RESET   "\033[0m"
#define ANSI_RED     "\033[31m"
#define ANSI_GREEN   "\033[32m"
#define ANSI_YELLOW  "\033[33m"
#define ANSI_BLUE    "\033[34m"
#define ANSI_MAGENTA "\033[35m"
#define ANSI_CYAN    "\033[36m"
#define ANSI_BOLD    "\033[1m"

static const char *addr_to_str_text(const sp_addr_t *a)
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

static const char *state_color(sp_port_state_t s)
{
    switch (s) {
        case SP_PORT_OPEN:           return ANSI_GREEN;
        case SP_PORT_CLOSED:         return ANSI_RED;
        case SP_PORT_FILTERED:       return ANSI_YELLOW;
        case SP_PORT_UNFILTERED:     return ANSI_BLUE;
        case SP_PORT_OPEN_FILTERED:  return ANSI_MAGENTA;
        case SP_PORT_CLOSED_FILTERED:return ANSI_RED;
        default:                     return ANSI_RESET;
    }
}

sp_err_t sp_output_text_write_header(sp_output_writer_t *out,
                                     const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    bool c = out->color;

    if (c) fprintf(fp, "%s%s", ANSI_BOLD, ANSI_CYAN);
    fprintf(fp, "Starting SpiderMap %s", 
            result->scanner_version[0] ? 
            result->scanner_version : SP_VERSION_STRING);
    if (c) fputs(ANSI_RESET, fp);
    fprintf(fp, " at %ld\n", (long)result->start_time);

    if (result->command_line[0]) {
        fprintf(fp, "Command line: %s\n", result->command_line);
    }

    fprintf(fp, "Scan type: %s\n", sp_scan_type_str(result->scan_type));
    fputs("------------------------------------------------------------\n", fp);

    out->header_written = true;
    out->host_count = 0;
    out->port_count = 0;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_text_write_host(sp_output_writer_t *out,
                                   const sp_host_result_t *host)
{
    if (!out || !out->fp || !host) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    bool c = out->color;

    fprintf(fp, "\n");
    if (c) fprintf(fp, "%s%s", ANSI_BOLD, ANSI_BLUE);
    fprintf(fp, "Report for %s", addr_to_str_text(&host->addr));
    if (c) fputs(ANSI_RESET, fp);

    if (host->hostname[0]) {
        fprintf(fp, " (%s)", host->hostname);
    }
    fprintf(fp, "\n");

    fprintf(fp, "Host is %s", sp_host_state_str(host->state));
    if (host->os_name[0]) {
        fprintf(fp, " -- %s", host->os_name);
        if (host->os_vendor[0]) {
            fprintf(fp, " (%s)", host->os_vendor);
        }
    }
    fprintf(fp, "\n");

    if (host->port_count > 0) {
        if (c) fprintf(fp, "%s", ANSI_BOLD);
        fprintf(fp, "%-10s %-10s %-15s %-20s %s\n",
                "PORT", "STATE", "SERVICE", "PRODUCT", "VERSION");
        if (c) fputs(ANSI_RESET, fp);

        for (size_t i = 0; i < host->port_count; i++) {
            const sp_port_result_t *p = &host->ports[i];

            if (c) fprintf(fp, "%s", state_color(p->state));

            fprintf(fp, "%-10u %-10s %-15s %-20s %s",
                    p->port,
                    sp_port_state_str(p->state),
                    p->service[0] ? p->service : "-",
                    p->product[0] ? p->product : "-",
                    p->version[0] ? p->version : "-");

            if (c) fputs(ANSI_RESET, fp);
            fputc('\n', fp);

            if (p->banner[0]) {
                fprintf(fp, "  |_banner: %s\n", p->banner);
            }

            out->port_count++;
        }
    } else {
        fprintf(fp, "No open ports found.\n");
    }

    out->host_count++;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_text_write_footer(sp_output_writer_t *out,
                                     const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;
    bool c = out->color;

    fputs("\n------------------------------------------------------------\n", fp);

    if (c) fprintf(fp, "%s%s", ANSI_BOLD, ANSI_CYAN);
    fputs("Scan Summary:\n", fp);
    if (c) fputs(ANSI_RESET, fp);

    fprintf(fp, "  Hosts scanned: %zu\n", out->host_count);
    fprintf(fp, "  Ports scanned: %zu\n", out->port_count);
    fprintf(fp, "  Packets sent: %lu\n", (unsigned long)result->packets_sent);
    fprintf(fp, "  Packets received: %lu\n",
            (unsigned long)result->packets_received);
    fprintf(fp, "  Average PPS: %.2f\n", result->avg_pps);
    fprintf(fp, "  End time: %ld\n", (long)result->end_time);

    if (c) fprintf(fp, "%s", ANSI_GREEN);
    fputs("SpiderMap done.\n", fp);
    if (c) fputs(ANSI_RESET, fp);

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}
