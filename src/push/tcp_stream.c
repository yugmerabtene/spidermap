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
#include <netdb.h>
#include <pthread.h>

sp_err_t sp_tcp_stream_connect(sp_push_client_t *client)
{
    if (!client) return SP_ERR_INVAL;

    struct addrinfo hints, *res, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", client->u.tcp.port);

    int err = getaddrinfo(client->u.tcp.host, port_str, &hints, &res);
    if (err != 0) return SP_ERR_DNS;

    int fd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;

        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }

        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);

    if (fd < 0) return SP_ERR_CONNECT;

    pthread_mutex_lock(&client->lock);
    client->u.tcp.fd = fd;
    client->u.tcp.connected = true;
    client->connected = true;
    client->retry_count = 0;
    pthread_mutex_unlock(&client->lock);

    return SP_OK;
}

sp_err_t sp_tcp_stream_send(sp_push_client_t *client, const char *data,
                            size_t len)
{
    if (!client || !data || len == 0) return SP_ERR_INVAL;

    pthread_mutex_lock(&client->lock);

    if (!client->u.tcp.connected) {
        pthread_mutex_unlock(&client->lock);
        return SP_ERR_NET;
    }

    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(client->u.tcp.fd, data + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            client->u.tcp.connected = false;
            client->connected = false;
            close(client->u.tcp.fd);
            client->u.tcp.fd = -1;
            pthread_mutex_unlock(&client->lock);
            return SP_ERR_IO;
        }
        sent += (size_t)n;
    }

    pthread_mutex_unlock(&client->lock);
    return SP_OK;
}

sp_err_t sp_tcp_stream_reconnect(sp_push_client_t *client)
{
    if (!client) return SP_ERR_INVAL;

    pthread_mutex_lock(&client->lock);

    if (client->u.tcp.connected) {
        close(client->u.tcp.fd);
        client->u.tcp.connected = false;
        client->connected = false;
    }

    if (client->retry_count >= client->max_retries) {
        pthread_mutex_unlock(&client->lock);
        return SP_ERR_PUSH;
    }

    client->retry_count++;
    pthread_mutex_unlock(&client->lock);

    return sp_tcp_stream_connect(client);
}

void sp_tcp_stream_close(sp_push_client_t *client)
{
    if (!client) return;

    pthread_mutex_lock(&client->lock);

    if (client->u.tcp.connected) {
        close(client->u.tcp.fd);
        client->u.tcp.fd = -1;
        client->u.tcp.connected = false;
        client->connected = false;
    }

    pthread_mutex_unlock(&client->lock);
}
