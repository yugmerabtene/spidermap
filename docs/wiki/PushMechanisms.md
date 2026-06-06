# Push Mechanisms

SpiderMap supports real-time result delivery through four push mechanisms: WebSocket, HTTP callback, TCP stream, and webhooks.

## Table of Contents

- [Overview](#overview)
- [WebSocket Push](#websocket-push)
- [HTTP Callback](#http-callback)
- [TCP Stream](#tcp-stream)
- [Webhooks](#webhooks)
  - [Slack](#slack)
  - [Discord](#discord)
  - [Telegram](#telegram)
  - [Custom Webhooks](#custom-webhooks)
- [Push API](#push-api)
- [Configuration](#configuration)
- [Message Format](#message-format)

## Overview

| Mechanism | Flag | Direction | Protocol | Use Case |
|-----------|------|-----------|----------|----------|
| WebSocket | `--push-websocket` | Server | WS/WSS | Real-time dashboards |
| HTTP Callback | `--push-http` | Client | HTTP/HTTPS | Collector services |
| TCP Stream | `--push-tcp` | Client | TCP | Custom integrations |
| Webhooks | `--push-webhook` | Client | HTTP/HTTPS | Chat notifications |

Push mechanisms operate concurrently with scanning, delivering results as they are discovered.

## WebSocket Push

The WebSocket server allows real-time clients to connect and receive scan results as JSON messages.

### Starting the WebSocket Server

```bash
spidermap -sS -sV \
  --push-websocket \
  --websocket-port 8080 \
  192.168.1.0/24
```

### Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `--websocket-port <port>` | 8080 | Server listen port |

### Server Details

- Supports up to 64 concurrent clients (`SP_PUSH_MAX_CLIENTS`)
- Implements RFC 6455 WebSocket protocol
- Text frames with JSON payloads
- Handles ping/pong for keepalive
- Graceful close handshake

### Connecting a Client

```javascript
// Browser JavaScript
const ws = new WebSocket('ws://localhost:8080');

ws.onopen = () => {
    console.log('Connected to SpiderMap');
};

ws.onmessage = (event) => {
    const data = JSON.parse(event.data);
    switch (data.type) {
        case 'scan_start':
            console.log('Scan started:', data.scan_type);
            break;
        case 'port':
            console.log(`${data.ip}:${data.port} - ${data.state}`);
            break;
        case 'scan_end':
            console.log('Scan complete');
            break;
    }
};

ws.onclose = () => {
    console.log('Disconnected');
};
```

```python
# Python with websockets
import asyncio
import json
import websockets

async def listen():
    async with websockets.connect('ws://localhost:8080') as ws:
        async for message in ws:
            data = json.loads(message)
            print(data)

asyncio.run(listen())
```

### WebSocket Frame Format

SpiderMap implements the full WebSocket frame encoding/decoding:

| Function | Description |
|----------|-------------|
| `sp_ws_encode_frame` | Encode a WebSocket frame |
| `sp_ws_decode_frame` | Decode a WebSocket frame |
| `sp_ws_handshake` | Perform the opening handshake |

Supported opcodes:
- `0x1` (Text): JSON result messages
- `0x8` (Close): Connection close
- `0x9` (Ping): Keepalive ping
- `0xA` (Pong): Keepalive pong

## HTTP Callback

Sends HTTP POST requests to a configured URL for each host result.

### Starting HTTP Callback

```bash
spidermap -sS -sV \
  --push-http \
  --http-callback-url http://collector:9000/api/results \
  192.168.1.0/24
```

### Configuration

| Option | Description |
|--------|-------------|
| `--http-callback-url <url>` | Target URL for POST requests |

### HTTP Details

- Method: POST
- Content-Type: application/json
- Configurable timeout and retry behavior
- Supports custom headers

### HTTP Configuration (Library)

```c
sp_push_client_t *client = NULL;
sp_push_create(&client, SP_PUSH_HTTP);
sp_push_configure_http(client,
    "http://collector:9000/api/results",
    5000,   // timeout_ms
    3       // max_retries
);

// Add custom headers
sp_push_add_header(client, "Authorization", "Bearer token123");
sp_push_add_header(client, "X-Scanner", "SpiderMap");

sp_push_connect(client);
```

### Expected Response

The collector should return HTTP 200 on success. Non-2xx responses trigger retries.

### Retry Behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Timeout | 5000ms | HTTP request timeout |
| Max retries | 3 | Number of retry attempts |
| Retry delay | 1000ms | Delay between retries |

## TCP Stream

Opens a persistent TCP connection and streams JSON results line-by-line.

### Starting TCP Stream

```bash
spidermap -sS --push-tcp 192.168.1.0/24
```

### TCP Details

- Persistent connection
- Newline-delimited JSON (one JSON object per line)
- Automatic reconnection on disconnect
- Low overhead (no HTTP framing)

### TCP Configuration (Library)

```c
sp_push_client_t *client = NULL;
sp_push_create(&client, SP_PUSH_TCP);
sp_push_configure_tcp(client, "collector.example.com", 9000);
sp_push_connect(client);
```

### Receiving TCP Stream

```bash
# Using netcat as a simple receiver
nc -l -p 9000 | while read -r line; do
    echo "$line" | jq .
done
```

```python
# Python TCP receiver
import socket
import json

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(('0.0.0.0', 9000))
sock.listen(1)

conn, addr = sock.accept()
buffer = b''
while True:
    data = conn.recv(4096)
    if not data:
        break
    buffer += data
    while b'\n' in buffer:
        line, buffer = buffer.split(b'\n', 1)
        result = json.loads(line)
        print(result)
```

### Reconnection

The TCP stream client automatically reconnects on connection failure with configurable retry behavior.

## Webhooks

Sends formatted messages to webhook URLs for chat and notification services.

### Starting Webhooks

```bash
spidermap -sS -sV \
  --push-webhook \
  --webhook-url https://hooks.slack.com/services/T.../B.../xxx \
  192.168.1.0/24
```

### Supported Platforms

| Platform | Type Enum | Payload Format |
|----------|-----------|----------------|
| Slack | `SP_WEBHOOK_SLACK` | `{"text": "...", "username": "...", "channel": "..."}` |
| Discord | `SP_WEBHOOK_DISCORD` | `{"content": "...", "username": "..."}` |
| Telegram | `SP_WEBHOOK_TELEGRAM` | `{"chat_id": "...", "text": "..."}` |
| Custom | `SP_WEBHOOK_CUSTOM` | Custom template |

### Slack

```bash
spidermap -sS -sV \
  --push-webhook \
  --webhook-url https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXX \
  192.168.1.0/24
```

Slack message format:

```json
{
  "text": "SpiderMap Scan Result",
  "username": "SpiderMap",
  "channel": "#security",
  "attachments": [
    {
      "color": "good",
      "title": "192.168.1.1 - 3 open ports",
      "fields": [
        {"title": "Port", "value": "22/tcp open ssh", "short": true},
        {"title": "Port", "value": "80/tcp open http", "short": true},
        {"title": "Port", "value": "443/tcp open https", "short": true}
      ]
    }
  ]
}
```

### Discord

```bash
spidermap -sS -sV \
  --push-webhook \
  --webhook-url https://discord.com/api/webhooks/.../... \
  192.168.1.0/24
```

Discord message format:

```json
{
  "content": "**SpiderMap Scan Result**\n192.168.1.1 - 3 open ports\n- 22/tcp open ssh\n- 80/tcp open http\n- 443/tcp open https",
  "username": "SpiderMap"
}
```

### Telegram

```bash
spidermap -sS -sV \
  --push-webhook \
  --webhook-url https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID> \
  192.168.1.0/24
```

### Custom Webhooks

```bash
spidermap -sS -sV \
  --push-webhook \
  --webhook-url https://my-service.example.com/webhook \
  192.168.1.0/24
```

### Webhook Configuration (Library)

```c
sp_push_client_t *client = NULL;
sp_push_create(&client, SP_PUSH_WEBHOOK);
sp_push_configure_webhook(client, SP_WEBHOOK_SLACK,
    "https://hooks.slack.com/services/...");
sp_push_connect(client);

// Send a host result
sp_push_send_host(client, &host_result);
```

### Webhook Payload Formatting

```c
sp_err_t sp_webhook_format_payload(
    const sp_webhook_config_t *cfg,
    const sp_host_result_t *host,
    char *buf, size_t *buf_len
);
```

The webhook formatter generates platform-specific JSON payloads from scan results.

## Push API

### Creating Push Clients

```c
sp_err_t sp_push_create(sp_push_client_t **client, sp_push_type_t type);
```

### Configuration Functions

```c
sp_err_t sp_push_configure_websocket(sp_push_client_t *client, uint16_t port);
sp_err_t sp_push_configure_http(sp_push_client_t *client, const char *url,
                                int timeout_ms, int max_retries);
sp_err_t sp_push_configure_tcp(sp_push_client_t *client, const char *host,
                               uint16_t port);
sp_err_t sp_push_configure_webhook(sp_push_client_t *client,
                                   sp_webhook_type_t type, const char *url);
sp_err_t sp_push_add_header(sp_push_client_t *client, const char *key,
                            const char *value);
```

### Sending Data

```c
sp_err_t sp_push_connect(sp_push_client_t *client);
sp_err_t sp_push_send_host(sp_push_client_t *client,
                           const sp_host_result_t *host);
sp_err_t sp_push_send_result(sp_push_client_t *client,
                             const sp_scan_result_t *result);
sp_err_t sp_push_flush(sp_push_client_t *client);
void     sp_push_destroy(sp_push_client_t *client);
```

### Lifecycle

```c
sp_push_client_t *client = NULL;

// Create and configure
sp_push_create(&client, SP_PUSH_WEBSOCKET);
sp_push_configure_websocket(client, 8080);

// Connect (starts listening for WebSocket)
sp_push_connect(client);

// Send results during scan
sp_push_send_host(client, &host);

// Flush and cleanup
sp_push_flush(client);
sp_push_destroy(client);
```

## Configuration

### Command-Line Summary

```bash
# WebSocket
--push-websocket --websocket-port 8080

# HTTP Callback
--push-http --http-callback-url http://host:port/path

# TCP Stream
--push-tcp

# Webhook
--push-webhook --webhook-url https://...

# Progress updates
--stats-every 1000
```

### Retry Configuration

All push mechanisms support automatic retry:

| Parameter | Default | Description |
|-----------|---------|-------------|
| Max retries | 5 | Maximum retry attempts |
| Retry delay | 1000ms | Delay between retries |

## Message Format

All push mechanisms deliver results as JSON. The message format matches the [JSON output format](OutputFormats.md#json-output) with additional streaming event types:

```json
{"type":"port","ip":"192.168.1.1","port":22,"protocol":"tcp","state":"open","service":"ssh"}
{"type":"host_done","ip":"192.168.1.1","ports_open":3}
{"type":"scan_end","hosts_up":10,"packets_sent":1000}
```

## See Also

- [Output Formats](OutputFormats.md) - File output format documentation
- [Usage](Usage.md) - Command-line push options
- [API Reference](API.md) - Push control API
- [Examples](Examples.md) - Real-time monitoring examples
