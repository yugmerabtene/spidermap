#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/core.h"
#include "spidermap/scanner.h"
#include "spidermap/target.h"
#include "spidermap/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <inttypes.h>
#include <sys/ioctl.h>

static volatile sig_atomic_t g_interrupted = 0;

static void signal_handler(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

static void print_banner(void)
{
    fprintf(stderr,
        "SpiderMap %s - High-Performance Network Scanner\n"
        "https://spidermap.dev\n"
        "------------------------------------------------------------\n",
        sp_version());
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [Scan Type] [Options] {target specification}\n"
        "\n"
        "SCAN TYPES:\n"
        "  -sS                 TCP SYN scan (default)\n"
        "  -sT                 TCP connect scan\n"
        "  -sU                 UDP scan\n"
        "  -sA                 TCP ACK scan\n"
        "  -sW                 TCP window scan\n"
        "  -sM                 TCP Maimon scan\n"
        "  -sN                 TCP NULL scan\n"
        "  -sF                 TCP FIN scan\n"
        "  -sX                 TCP Xmas scan\n"
        "  -sI <zombie>        TCP idle scan\n"
        "  -sY                 SCTP INIT scan\n"
        "  -sZ                 SCTP COOKIE-ECHO scan\n"
        "  -sn                 Ping scan (no ports)\n"
        "  -sP                 Host discovery\n"
        "\n"
        "HOST DISCOVERY:\n"
        "  -Pn                 Treat all hosts as online\n"
        "  -PS <portlist>      TCP SYN discovery\n"
        "  -PA <portlist>      TCP ACK discovery\n"
        "  -PU <portlist>      UDP discovery\n"
        "  -PE                 ICMP echo discovery\n"
        "  -PP                 ICMP timestamp discovery\n"
        "  -PM                 ICMP netmask discovery\n"
        "\n"
        "PORT SPECIFICATION:\n"
        "  -p <port(s)>        Ports to scan (e.g. 80,443,8000-8100)\n"
        "  --top-ports <n>     Scan top N most common ports\n"
        "  --port-ratio <r>    Scan ports with ratio >= r\n"
        "  -F                  Fast scan (top 100 ports)\n"
        "  --all-ports         Scan all 65535 ports\n"
        "\n"
        "SERVICE/VERSION DETECTION:\n"
        "  -sV                 Enable service version detection\n"
        "  --version-intensity <0-9>  Set version scan intensity\n"
        "  --os-detect         Enable OS detection\n"
        "  -A                  Aggressive (OS + version + scripts + traceroute)\n"
        "\n"
        "TIMING AND PERFORMANCE:\n"
        "  -T0                 Paranoid (1 pps)\n"
        "  -T1                 Sneaky (5 pps)\n"
        "  -T2                 Polite (10 pps)\n"
        "  -T3                 Normal (1000 pps, default)\n"
        "  -T4                 Aggressive (10000 pps)\n"
        "  -T5                 Insane (100000 pps)\n"
        "  --min-rate <pps>    Minimum send rate\n"
        "  --max-rate <pps>    Maximum send rate\n"
        "  --max-retries <n>   Max port scan retransmissions\n"
        "  --host-timeout <ms> Give up on host after ms\n"
        "  --scan-delay <ms>   Delay between probes\n"
        "\n"
        "OUTPUT:\n"
        "  -oJ <file>          JSON output\n"
        "  -oX <file>          XML output\n"
        "  -oC <file>          CSV output\n"
        "  -oN <file>          Normal text output\n"
        "  -oA <prefix>        Output in all formats\n"
        "  -v                  Increase verbosity\n"
        "  -q                  Quiet mode\n"
        "  --reason            Show reasons for port states\n"
        "  --packet-trace      Show sent/received packets\n"
        "\n"
        "PUSH / REAL-TIME:\n"
        "  --push-websocket <url>  Push results via WebSocket\n"
        "  --push-http <url>       Push results via HTTP callback\n"
        "  --push-tcp <host:port>  Push results via TCP stream\n"
        "\n"
        "NETWORK / TOPOLOGY:\n"
        "  --topology              Build network topology map\n"
        "  --topology-export <f>   Export topology as DOT file\n"
        "\n"
        "EVASION / FIREWALL:\n"
        "  -f                  Fragment packets\n"
        "  --mtu <n>           Custom fragment MTU\n"
        "  -D <decoy1,decoy2>  Use decoy addresses\n"
        "  -S <addr>           Spoof source address\n"
        "  -e <interface>      Use specified interface\n"
        "  -g <port>           Use specified source port\n"
        "\n"
        "MISCELLANEOUS:\n"
        "  -iL <file>          Read targets from file\n"
        "  --exclude <spec>    Exclude hosts/networks\n"
        "  --exclude-file <f>  Exclude from file\n"
        "  --resume <file>     Resume aborted scan\n"
        "  --shard <i/n>       Split scan into n shards, use shard i\n"
        "  --randomize-hosts   Randomize host scan order\n"
        "  --randomize-ports   Randomize port scan order\n"
        "  --threads <n>       Number of worker threads\n"
        "  --data-dir <dir>    Data files directory\n"
        "  --log-file <file>   Log to file\n"
        "  --stats-every <ms>  Print stats every ms\n"
        "  -h, --help          Show this help\n"
        "  -V, --version       Show version\n"
        "\n"
        "EXAMPLES:\n"
        "  %s -sS -p 80,443 192.168.1.0/24\n"
        "  %s -sV -T4 -oJ scan.json 10.0.0.0/8\n"
        "  %s -sS -sU --topology --push-websocket ws://localhost:9090 172.16.0.0/12\n"
        "  %s -iL targets.txt -oA results\n",
        prog, prog, prog, prog, prog);
}

typedef struct {
    sp_ctx_t *ctx;
    bool      quiet;
    int       term_width;
    int64_t   last_print_us;
} progress_ctx_t;

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

static int get_term_width(void)
{
    struct winsize w;
    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_col > 0)
        return (int)w.ws_col;
    return 80;
}

static void progress_callback(double progress, uint64_t scanned, uint64_t total, void *userdata)
{
    progress_ctx_t *pc = (progress_ctx_t *)userdata;
    if (pc->quiet) return;

    int64_t now = now_us();
    if (now - pc->last_print_us < 250000) return;
    pc->last_print_us = now;

    const sp_config_t *cfg = sp_get_config(pc->ctx);
    (void)cfg;

    uint64_t psent = sp_packets_sent(pc->ctx);
    uint64_t precv = sp_packets_received(pc->ctx);
    double pps = sp_pps(pc->ctx);
    uint64_t up = sp_hosts_up(pc->ctx);
    uint64_t open = sp_ports_open(pc->ctx);

    int bar_width = pc->term_width - 50;
    if (bar_width < 10) bar_width = 10;
    int filled = (int)(progress * bar_width);
    if (filled > bar_width) filled = bar_width;

    fprintf(stderr, "\rProgress: [");
    for (int i = 0; i < bar_width; i++) {
        if (i < filled) fprintf(stderr, "=");
        else if (i == filled) fprintf(stderr, ">");
        else fprintf(stderr, " ");
    }
    fprintf(stderr, "] %5.1f%% | %" PRIu64 "/%" PRIu64 " hosts | %" PRIu64 " up | "
            "%" PRIu64 " open | %.0f pps | %" PRIu64 " sent/%" PRIu64 " recv",
            progress * 100.0, scanned, total, up, open, pps, psent, precv);
    fflush(stderr);
}

static void print_results_text(const sp_scan_result_t *res)
{
    fprintf(stdout, "\nScan Report: SpiderMap %s\n", res->scanner_version);
    fprintf(stdout, "Scan type: %s | Mode: %s\n",
            sp_scan_type_str(res->scan_type),
            res->scan_mode == SP_MODE_FAST ? "fast" :
            res->scan_mode == SP_MODE_DEEP ? "deep" : "adaptive");

    double elapsed = (double)(res->end_time - res->start_time) / 1000000.0;
    fprintf(stdout, "Scan started: %.3fs ago | Duration: %.3fs\n", elapsed, elapsed);
    fprintf(stdout, "Statistics: %" PRIu64 " packets sent, %" PRIu64 " received "
            "(%.1f avg pps)\n", res->packets_sent, res->packets_received, res->avg_pps);
    fprintf(stdout, "------------------------------------------------------------\n");

    for (size_t i = 0; i < res->host_count; i++) {
        const sp_host_result_t *h = &res->hosts[i];
        char addr_str[INET6_ADDRSTRLEN];

        if (h->addr.family == AF_INET) {
            uint32_t ip = ntohl(h->addr.sa.v4.sin_addr.s_addr);
            snprintf(addr_str, sizeof(addr_str), "%u.%u.%u.%u",
                     (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                     (ip >> 8) & 0xFF, ip & 0xFF);
        } else {
            snprintf(addr_str, sizeof(addr_str), "(unknown)");
        }

        fprintf(stdout, "Host: %s (%s)\tState: %s",
                addr_str,
                h->hostname[0] ? h->hostname : "",
                sp_host_state_str(h->state));

        if (h->os_name[0])
            fprintf(stdout, "\tOS: %s (%.0f%%)", h->os_name, h->os_accuracy * 100.0);
        if (h->distance > 0)
            fprintf(stdout, "\tDistance: %d", h->distance);
        fprintf(stdout, "\n");

        for (size_t j = 0; j < h->port_count; j++) {
            const sp_port_result_t *p = &h->ports[j];
            fprintf(stdout, "  PORT      STATE         SERVICE        PRODUCT          VERSION\n");
            fprintf(stdout, "  %-5u/%-4s %-13s %-14s %-16s %s\n",
                    p->port, sp_proto_str(p->proto),
                    sp_port_state_str(p->state),
                    p->service[0] ? p->service : "",
                    p->product[0] ? p->product : "",
                    p->version[0] ? p->version : "");

            if (p->banner[0])
                fprintf(stdout, "    |_  Banner: %s\n", p->banner);
            if (p->extra[0])
                fprintf(stdout, "    |_  Extra: %s\n", p->extra);
        }
        fprintf(stdout, "\n");
    }

    fprintf(stdout, "------------------------------------------------------------\n");
    fprintf(stdout, "Scan done: %" PRIu64 " host(s) scanned in %.3f seconds\n",
            res->host_count, elapsed);
    fprintf(stdout, "%" PRIu64 " packets sent, %" PRIu64 " received.\n",
            res->packets_sent, res->packets_received);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "-h") == 0) || (strcmp(argv[i], "--help") == 0)) {
            print_usage(argv[0]);
            return 0;
        }
        if ((strcmp(argv[i], "-V") == 0) || (strcmp(argv[i], "--version") == 0)) {
            printf("SpiderMap version %s\n", sp_version());
            return 0;
        }
    }

    sp_config_t cfg;
    sp_err_t err = sp_config_default(&cfg);
    if (err != SP_OK) {
        fprintf(stderr, "Error: failed to initialize default config: %s\n", sp_err_str(err));
        return 1;
    }

    err = sp_config_parse(&cfg, argc, argv);
    if (err != SP_OK) {
        fprintf(stderr, "Error: failed to parse arguments: %s\n", sp_err_str(err));
        return 1;
    }

    err = sp_config_validate(&cfg);
    if (err != SP_OK) {
        fprintf(stderr, "Error: invalid configuration: %s\n", sp_err_str(err));
        return 1;
    }

    sp_ctx_t *ctx = sp_create();
    if (!ctx) {
        fprintf(stderr, "Error: failed to create SpiderMap context\n");
        return 1;
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    if (!cfg.quiet) {
        print_banner();
    }

    for (size_t i = 0; i < cfg.target_count; i++) {
        err = sp_add_target(ctx, cfg.target_list[i]);
        if (err != SP_OK) {
            fprintf(stderr, "Warning: failed to add target '%s': %s\n",
                    cfg.target_list[i], sp_err_str(err));
        }
    }

    if (cfg.target_file[0]) {
        err = sp_add_target_file(ctx, cfg.target_file);
        if (err != SP_OK) {
            fprintf(stderr, "Error: failed to load targets from '%s': %s\n",
                    cfg.target_file, sp_err_str(err));
            sp_destroy(ctx);
            return 1;
        }
    }

    for (size_t i = 0; i < cfg.exclude_count; i++) {
        sp_exclude_target(ctx, cfg.exclude_list[i]);
    }

    if (cfg.exclude_file[0]) {
        sp_add_target_file(ctx, cfg.exclude_file);
    }

    if (cfg.ports && cfg.port_count > 0) {
        char portbuf[4096];
        size_t off = 0;
        for (size_t i = 0; i < cfg.port_count && off < sizeof(portbuf) - 16; i++) {
            if (i > 0) portbuf[off++] = ',';
            off += (size_t)snprintf(portbuf + off, sizeof(portbuf) - off, "%u", cfg.ports[i]);
        }
        portbuf[off] = '\0';
        sp_add_port(ctx, portbuf);
    }

    progress_ctx_t pc;
    pc.ctx = ctx;
    pc.quiet = cfg.quiet;
    pc.term_width = get_term_width();
    pc.last_print_us = 0;

    sp_set_callback_progress(ctx, progress_callback, &pc);

    if (cfg.push_websocket || cfg.push_http || cfg.push_tcp) {
        err = sp_push_start(ctx);
        if (err != SP_OK) {
            fprintf(stderr, "Warning: failed to start push channel: %s\n", sp_err_str(err));
        }
    }

    if (!cfg.quiet) {
        fprintf(stderr, "Initiating scan...\n");
        fprintf(stderr, "Scan type: %s | Timing: %s\n",
                sp_scan_type_str(cfg.scan_type),
                cfg.timing == SP_TIMING_PARANOID ? "Paranoid (T0)" :
                cfg.timing == SP_TIMING_SNEAKY ? "Sneaky (T1)" :
                cfg.timing == SP_TIMING_POLITE ? "Polite (T2)" :
                cfg.timing == SP_TIMING_NORMAL ? "Normal (T3)" :
                cfg.timing == SP_TIMING_AGGRESSIVE ? "Aggressive (T4)" :
                cfg.timing == SP_TIMING_INSANE ? "Insane (T5)" : "Normal (T3)");
        if (cfg.os_detect) fprintf(stderr, "OS detection enabled\n");
        if (cfg.service_detect) fprintf(stderr, "Service/version detection enabled\n");
        if (cfg.topology_map) fprintf(stderr, "Topology mapping enabled\n");
        fprintf(stderr, "------------------------------------------------------------\n");
    }

    err = sp_scan_run(ctx);
    if (err != SP_OK && err != SP_ERR_SCAN) {
        fprintf(stderr, "\nError: scan failed: %s\n", sp_err_str(err));
    }

    if (!cfg.quiet) {
        fprintf(stderr, "\n");
    }

    const sp_scan_result_t *res = sp_get_results(ctx);
    if (res) {
        if (res->host_count > 0 && !cfg.quiet) {
            print_results_text(res);
        } else if (!cfg.quiet) {
            fprintf(stdout, "No hosts found matching criteria.\n");
        }
    }

    if (cfg.push_websocket || cfg.push_http || cfg.push_tcp) {
        sp_push_stop(ctx);
    }

    if (cfg.target_list) {
        for (size_t i = 0; i < cfg.target_count; i++)
            free(cfg.target_list[i]);
        free(cfg.target_list);
    }
    if (cfg.exclude_list) {
        for (size_t i = 0; i < cfg.exclude_count; i++)
            free(cfg.exclude_list[i]);
        free(cfg.exclude_list);
    }
    if (cfg.ports)
        free(cfg.ports);

    sp_destroy(ctx);

    if (!cfg.quiet) {
        fprintf(stderr, "Scan complete.\n");
    }

    return (err != SP_OK) ? 1 : 0;
}
