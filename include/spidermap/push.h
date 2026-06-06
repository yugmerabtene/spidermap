#ifndef SPIDERMAP_PUSH_H
#define SPIDERMAP_PUSH_H

#include "types.h"
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>

#define SP_PUSH_MAX_CLIENTS    64
#define SP_PUSH_MAX_HEADERS    16
#define SP_PUSH_MAX_RETRIES    5
#define SP_PUSH_RECV_BUF     4096
#define SP_PUSH_SEND_BUF     65536
#define SP_WS_GUID           "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define SP_WS_KEY_LEN        24
#define SP_WS_ACCEPT_LEN     28
#define SP_WS_HEADER_LEN     14
#define SP_WS_MAX_FRAME      (1 << 20)

#define SP_WS_OPCODE_CONT  0x0
#define SP_WS_OPCODE_TEXT  0x1
#define SP_WS_OPCODE_BIN   0x2
#define SP_WS_OPCODE_CLOSE 0x8
#define SP_WS_OPCODE_PING  0x9
#define SP_WS_OPCODE_PONG  0xA

#define SP_WS_FIN_BIT      0x80
#define SP_WS_MASK_BIT     0x80

typedef enum {
    SP_WEBHOOK_SLACK = 0,
    SP_WEBHOOK_DISCORD,
    SP_WEBHOOK_TELEGRAM,
    SP_WEBHOOK_CUSTOM,
    SP_WEBHOOK_COUNT
} sp_webhook_type_t;

typedef struct {
    char key[256];
    char value[1024];
} sp_http_header_t;

typedef struct {
    char             url[SP_MAX_PATH];
    char             host[256];
    uint16_t         port;
    bool             use_tls;
    char             path[SP_MAX_PATH];
    sp_http_header_t headers[SP_PUSH_MAX_HEADERS];
    size_t           header_count;
    int              timeout_ms;
    int              max_retries;
    int              retry_delay_ms;
} sp_http_config_t;

typedef struct {
    int              fd;
    bool             connected;
    bool             handshake_done;
    char             client_key[SP_WS_KEY_LEN + 1];
    uint8_t          recv_buf[SP_PUSH_RECV_BUF];
    size_t           recv_len;
    pthread_mutex_t  lock;
} sp_ws_client_t;

typedef struct {
    int              listen_fd;
    uint16_t         port;
    sp_ws_client_t   clients[SP_PUSH_MAX_CLIENTS];
    size_t           client_count;
    pthread_mutex_t  lock;
    bool             running;
} sp_ws_server_t;

typedef struct {
    sp_webhook_type_t type;
    char              url[SP_MAX_PATH];
    char              template[4096];
    char              bot_name[128];
    char              channel[128];
} sp_webhook_config_t;

typedef struct {
    sp_push_type_t   type;
    bool             connected;
    pthread_mutex_t  lock;
    int              retry_count;
    int              max_retries;
    int              retry_delay_ms;
    union {
        sp_ws_server_t    ws;
        sp_http_config_t  http;
        struct {
            int           fd;
            char          host[256];
            uint16_t      port;
            bool          connected;
        } tcp;
        sp_webhook_config_t webhook;
    } u;
} sp_push_client_t;

sp_err_t sp_push_create(sp_push_client_t **client, sp_push_type_t type);
sp_err_t sp_push_configure_websocket(sp_push_client_t *client, uint16_t port);
sp_err_t sp_push_configure_http(sp_push_client_t *client, const char *url,
                                int timeout_ms, int max_retries);
sp_err_t sp_push_configure_tcp(sp_push_client_t *client, const char *host,
                               uint16_t port);
sp_err_t sp_push_configure_webhook(sp_push_client_t *client,
                                   sp_webhook_type_t type, const char *url);
sp_err_t sp_push_add_header(sp_push_client_t *client, const char *key,
                            const char *value);

sp_err_t sp_push_connect(sp_push_client_t *client);
sp_err_t sp_push_send_host(sp_push_client_t *client,
                           const sp_host_result_t *host);
sp_err_t sp_push_send_result(sp_push_client_t *client,
                             const sp_scan_result_t *result);
sp_err_t sp_push_flush(sp_push_client_t *client);
void     sp_push_destroy(sp_push_client_t *client);

sp_err_t sp_ws_server_init(sp_ws_server_t *srv, uint16_t port);
sp_err_t sp_ws_server_accept(sp_ws_server_t *srv);
sp_err_t sp_ws_server_broadcast(sp_ws_server_t *srv, const char *msg,
                                size_t len);
sp_err_t sp_ws_handshake(int fd, const char *key, char *accept_key);
sp_err_t sp_ws_encode_frame(uint8_t *buf, size_t *buf_len, uint8_t opcode,
                            const uint8_t *payload, size_t payload_len,
                            bool mask);
sp_err_t sp_ws_decode_frame(const uint8_t *buf, size_t buf_len,
                            uint8_t *opcode, uint8_t *payload,
                            size_t *payload_len, size_t *consumed);
void     sp_ws_server_destroy(sp_ws_server_t *srv);

sp_err_t sp_http_post(const sp_http_config_t *cfg, const char *body,
                      size_t body_len, char *resp_buf, size_t *resp_len);
sp_err_t sp_http_build_request(char *buf, size_t *buf_len, const char *method,
                               const sp_http_config_t *cfg, const char *body,
                               size_t body_len);
sp_err_t sp_http_parse_status(const char *resp, int *status_code);

sp_err_t sp_tcp_stream_connect(sp_push_client_t *client);
sp_err_t sp_tcp_stream_send(sp_push_client_t *client, const char *data,
                            size_t len);
sp_err_t sp_tcp_stream_reconnect(sp_push_client_t *client);
void     sp_tcp_stream_close(sp_push_client_t *client);

sp_err_t sp_webhook_format_payload(const sp_webhook_config_t *cfg,
                                   const sp_host_result_t *host,
                                   char *buf, size_t *buf_len);
sp_err_t sp_webhook_send(sp_push_client_t *client,
                         const sp_host_result_t *host);

#endif
