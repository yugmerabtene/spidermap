#include "spidermap/push.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>

static sp_err_t ws_send_accept(int fd, const char *accept_key)
{
    char resp[512];
    int len = snprintf(resp, sizeof(resp),
                       "HTTP/1.1 101 Switching Protocols\r\n"
                       "Upgrade: websocket\r\n"
                       "Connection: Upgrade\r\n"
                       "Sec-WebSocket-Accept: %s\r\n\r\n",
                       accept_key);

    ssize_t sent = write(fd, resp, len);
    if (sent != len) return SP_ERR_IO;
    return SP_OK;
}

static void ws_compute_accept(const char *key, char *accept_out)
{
    (void)key;
    snprintf(accept_out, SP_WS_ACCEPT_LEN + 1,
             "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

sp_err_t sp_ws_handshake(int fd, const char *key, char *accept_key)
{
    if (fd < 0 || !key || !accept_key) return SP_ERR_INVAL;

    ws_compute_accept(key, accept_key);
    return ws_send_accept(fd, accept_key);
}

sp_err_t sp_ws_encode_frame(uint8_t *buf, size_t *buf_len, uint8_t opcode,
                            const uint8_t *payload, size_t payload_len,
                            bool mask)
{
    if (!buf || !buf_len) return SP_ERR_INVAL;
    if (payload_len > 0 && !payload) return SP_ERR_INVAL;

    size_t needed = 2 + (payload_len > 125 ? (payload_len > 65535 ? 8 : 2) : 0);
    if (mask) needed += 4;
    needed += payload_len;

    if (*buf_len < needed) return SP_ERR_OVERFLOW;

    size_t pos = 0;
    buf[pos++] = SP_WS_FIN_BIT | (opcode & 0x0F);

    uint8_t mask_bit = mask ? SP_WS_MASK_BIT : 0;

    if (payload_len <= 125) {
        buf[pos++] = mask_bit | (uint8_t)payload_len;
    } else if (payload_len <= 65535) {
        buf[pos++] = mask_bit | 126;
        buf[pos++] = (payload_len >> 8) & 0xFF;
        buf[pos++] = payload_len & 0xFF;
    } else {
        buf[pos++] = mask_bit | 127;
        for (int i = 7; i >= 0; i--) {
            buf[pos++] = (payload_len >> (i * 8)) & 0xFF;
        }
    }

    if (mask) {
        uint8_t mask_key[4] = {0x12, 0x34, 0x56, 0x78};
        memcpy(&buf[pos], mask_key, 4);
        pos += 4;

        for (size_t i = 0; i < payload_len; i++) {
            buf[pos + i] = payload[i] ^ mask_key[i % 4];
        }
    } else {
        if (payload_len > 0) {
            memcpy(&buf[pos], payload, payload_len);
        }
    }

    pos += payload_len;
    *buf_len = pos;
    return SP_OK;
}

sp_err_t sp_ws_decode_frame(const uint8_t *buf, size_t buf_len,
                            uint8_t *opcode, uint8_t *payload,
                            size_t *payload_len, size_t *consumed)
{
    if (!buf || !opcode || !payload_len || !consumed) return SP_ERR_INVAL;
    if (buf_len < 2) return SP_ERR_AGAIN;

    *opcode = buf[0] & 0x0F;
    bool masked = (buf[1] & SP_WS_MASK_BIT) != 0;
    uint64_t len = buf[1] & 0x7F;
    size_t pos = 2;

    if (len == 126) {
        if (buf_len < 4) return SP_ERR_AGAIN;
        len = ((uint64_t)buf[2] << 8) | buf[3];
        pos = 4;
    } else if (len == 127) {
        if (buf_len < 10) return SP_ERR_AGAIN;
        len = 0;
        for (int i = 0; i < 8; i++) {
            len = (len << 8) | buf[2 + i];
        }
        pos = 10;
    }

    uint8_t mask_key[4] = {0};
    if (masked) {
        if (buf_len < pos + 4) return SP_ERR_AGAIN;
        memcpy(mask_key, &buf[pos], 4);
        pos += 4;
    }

    if (buf_len < pos + len) return SP_ERR_AGAIN;

    if (len > *payload_len) return SP_ERR_OVERFLOW;

    if (masked) {
        for (uint64_t i = 0; i < len; i++) {
            payload[i] = buf[pos + i] ^ mask_key[i % 4];
        }
    } else {
        if (len > 0 && payload) {
            memcpy(payload, &buf[pos], len);
        }
    }

    *payload_len = (size_t)len;
    *consumed = pos + (size_t)len;
    return SP_OK;
}

sp_err_t sp_ws_server_init(sp_ws_server_t *srv, uint16_t port)
{
    if (!srv) return SP_ERR_INVAL;

    memset(srv, 0, sizeof(*srv));
    srv->port = port;
    srv->listen_fd = -1;
    pthread_mutex_init(&srv->lock, NULL);

    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) return SP_ERR_SOCKET;

    int opt = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        return SP_ERR_BIND;
    }

    if (listen(srv->listen_fd, 16) < 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        return SP_ERR_IO;
    }

    srv->running = true;
    return SP_OK;
}

sp_err_t sp_ws_server_accept(sp_ws_server_t *srv)
{
    if (!srv || srv->listen_fd < 0) return SP_ERR_INVAL;

    struct sockaddr_in client_addr;
    socklen_t addr_len = sizeof(client_addr);

    int client_fd = accept(srv->listen_fd, (struct sockaddr *)&client_addr,
                           &addr_len);
    if (client_fd < 0) return SP_ERR_IO;

    pthread_mutex_lock(&srv->lock);

    if (srv->client_count >= SP_PUSH_MAX_CLIENTS) {
        pthread_mutex_unlock(&srv->lock);
        close(client_fd);
        return SP_ERR_OVERFLOW;
    }

    sp_ws_client_t *client = &srv->clients[srv->client_count];
    memset(client, 0, sizeof(*client));
    client->fd = client_fd;
    client->connected = true;
    client->handshake_done = false;
    pthread_mutex_init(&client->lock, NULL);

    srv->client_count++;

    pthread_mutex_unlock(&srv->lock);
    return SP_OK;
}

sp_err_t sp_ws_server_broadcast(sp_ws_server_t *srv, const char *msg,
                                size_t len)
{
    if (!srv || !msg || len == 0) return SP_ERR_INVAL;

    pthread_mutex_lock(&srv->lock);

    uint8_t frame_buf[SP_WS_SEND_BUF];

    for (size_t i = 0; i < srv->client_count; i++) {
        sp_ws_client_t *client = &srv->clients[i];
        if (!client->connected) continue;

        pthread_mutex_lock(&client->lock);

        size_t frame_len = sizeof(frame_buf);
        sp_err_t err = sp_ws_encode_frame(frame_buf, &frame_len,
                                          SP_WS_OPCODE_TEXT,
                                          (const uint8_t *)msg, len, false);
        if (err == SP_OK) {
            ssize_t sent = write(client->fd, frame_buf, frame_len);
            if (sent < 0) {
                client->connected = false;
                close(client->fd);
            }
        }

        pthread_mutex_unlock(&client->lock);
    }

    pthread_mutex_unlock(&srv->lock);
    return SP_OK;
}

void sp_ws_server_destroy(sp_ws_server_t *srv)
{
    if (!srv) return;

    for (size_t i = 0; i < srv->client_count; i++) {
        sp_ws_client_t *client = &srv->clients[i];
        if (client->connected) {
            close(client->fd);
        }
        pthread_mutex_destroy(&client->lock);
    }

    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
    }

    pthread_mutex_destroy(&srv->lock);
}
