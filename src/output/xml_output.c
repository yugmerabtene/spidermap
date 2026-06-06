#include "spidermap/output.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <arpa/inet.h>

static void xml_escape(FILE *fp, const char *s)
{
    if (!s) return;
    for (const char *p = s; *p; p++) {
        switch (*p) {
            case '<':  fputs("&lt;", fp);   break;
            case '>':  fputs("&gt;", fp);   break;
            case '&':  fputs("&amp;", fp);  break;
            case '"':  fputs("&quot;", fp); break;
            case '\'': fputs("&apos;", fp); break;
            default:   fputc(*p, fp);       break;
        }
    }
}

static const char *addr_to_str_xml(const sp_addr_t *a)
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

sp_err_t sp_output_xml_write_header(sp_output_writer_t *out,
                                    const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;

    fputs("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n", fp);
    fputs("<!DOCTYPE spidermapscan SYSTEM "
          "\"https://spidermap.io/dtd/spidermap.dtd\">\n", fp);

    fprintf(fp, "<spidermapscan scanner=\"spidermap\" version=\"%s\" "
            "start=\"%ld\" scan_type=\"%s\">\n",
            result->scanner_version[0] ?
            result->scanner_version : SP_VERSION_STRING,
            (long)result->start_time,
            sp_scan_type_str(result->scan_type));

    if (result->command_line[0]) {
        fputs("  <command_line>", fp);
        xml_escape(fp, result->command_line);
        fputs("</command_line>\n", fp);
    }

    fputs("  <scan_task>\n", fp);
    fprintf(fp, "    <scan_type>%s</scan_type>\n",
            sp_scan_type_str(result->scan_type));
    fputs("  </scan_task>\n", fp);

    out->header_written = true;
    out->host_count = 0;
    out->port_count = 0;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_xml_write_host(sp_output_writer_t *out,
                                  const sp_host_result_t *host)
{
    if (!out || !out->fp || !host) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;

    fprintf(fp, "  <host starttime=\"%ld\" endtime=\"%ld\">\n",
            (long)host->scan_time_us, (long)host->scan_time_us);

    fprintf(fp, "    <status state=\"%s\"/>\n",
            sp_host_state_str(host->state));

    fprintf(fp, "    <address addr=\"%s\" addrtype=\"ipv4\"/>\n",
            addr_to_str_xml(&host->addr));

    if (host->hostname[0]) {
        fprintf(fp, "    <hostname name=\"%s\"/>\n", host->hostname);
    }

    if (host->os_name[0]) {
        fputs("    <os>\n", fp);
        fputs("      <osmatch>\n", fp);
        fprintf(fp, "        <name>");
        xml_escape(fp, host->os_name);
        fputs("</name>\n", fp);
        fprintf(fp, "        <vendor>");
        xml_escape(fp, host->os_vendor);
        fputs("</vendor>\n", fp);
        fprintf(fp, "        <accuracy>%.1f</accuracy>\n",
                (double)host->os_accuracy);
        fputs("      </osmatch>\n", fp);
        fputs("    </os>\n", fp);
    }

    fputs("    <ports>\n", fp);

    for (size_t i = 0; i < host->port_count; i++) {
        const sp_port_result_t *p = &host->ports[i];

        fprintf(fp, "      <port protocol=\"%s\" portid=\"%u\">\n",
                sp_proto_str(p->proto), p->port);

        fprintf(fp, "        <state state=\"%s\"/>\n",
                sp_port_state_str(p->state));

        if (p->service[0] || p->product[0] || p->version[0]) {
            fputs("        <service", fp);
            if (p->service[0]) {
                fprintf(fp, " name=\"%s\"", p->service);
            }
            if (p->product[0]) {
                fprintf(fp, " product=\"");
                xml_escape(fp, p->product);
                fputs("\"", fp);
            }
            if (p->version[0]) {
                fprintf(fp, " version=\"");
                xml_escape(fp, p->version);
                fputs("\"", fp);
            }
            fputs("/>\n", fp);
        }

        if (p->banner[0]) {
            fputs("        <banner><![CDATA[", fp);
            fputs(p->banner, fp);
            fputs("]]></banner>\n", fp);
        }

        fprintf(fp, "        <ttl>%u</ttl>\n", p->ttl);

        fputs("      </port>\n", fp);
        out->port_count++;
    }

    fputs("    </ports>\n", fp);
    fputs("  </host>\n", fp);

    out->host_count++;

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}

sp_err_t sp_output_xml_write_footer(sp_output_writer_t *out,
                                    const sp_scan_result_t *result)
{
    if (!out || !out->fp) return SP_ERR_INVAL;

    pthread_mutex_lock(&out->lock);

    FILE *fp = out->fp;

    fputs("  <runstats>\n", fp);
    fprintf(fp, "    <finished time=\"%ld\"/>\n", (long)result->end_time);
    fprintf(fp, "    <hosts up=\"%zu\" down=\"0\" total=\"%zu\"/>\n",
            out->host_count, out->host_count);
    fprintf(fp, "    <packets sent=\"%lu\" received=\"%lu\"/>\n",
            (unsigned long)result->packets_sent,
            (unsigned long)result->packets_received);
    fputs("  </runstats>\n", fp);

    fputs("</spidermapscan>\n", fp);

    pthread_mutex_unlock(&out->lock);
    return SP_OK;
}
