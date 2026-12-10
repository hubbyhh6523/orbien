---
sidebar_position: 2
sidebar_label: WebSocket
title: WebSocket
---

# WebSocket

Shares the server `listen` address with TCP. Useful when you need to traverse an HTTP proxy, or when only WebSocket is allowed. For TLS, see [TLS](../tls.md).

## Example

Server:

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"

[transport]
tcpMux = true
```

Client:

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9527"

[transport]
protocol = "websocket"
tcpMux = true
heartbeatInterval = -1
```

## Client parameters

| Parameter                     | Required | Default | Description                                                                                          |
|-------------------------------|----------|---------|------------------------------------------------------------------------------------------------------|
| `transport.protocol`          | Yes      | `tcp`   | Always `websocket` (or `ws`)                                                                         |
| `transport.tcpMux`            | No       | `true`  | TCP multiplexing; must match the server                                                              |
| `transport.heartbeatInterval` | No       | `-1`    | Application heartbeat interval (seconds); `-1` disables it. Becomes `30` when `tcpMux` is off        |
| `transport.heartbeatTimeout`  | No       | `-1`    | Heartbeat timeout (seconds); disconnect if no Pong. Becomes `90` when `tcpMux` is off; see [TCP Multiplexing](../tcp-mux.md) |
| `transport.wsPath` | No | `/~!orbien` | WebSocket upgrade path; must match the server exactly, restart/reconnect to change |
| `transport.tcpKeepaliveIdle` | No | `30` | Idle seconds before TCP keepalive probes on the physical connection; `0` disables keepalive |
| `transport.tcpKeepaliveInterval` | No | `10` | Keepalive probe interval (seconds); `0` keeps the OS default spacing |

## Server parameters

| Parameter          | Required | Default          | Description                          |
|--------------------|----------|------------------|--------------------------------------|
| `listen`           | Yes      | `0.0.0.0:9527`   | Shared listen address with TCP       |
| `transport.tcpMux` | No       | `true`           | TCP multiplexing; must match the client |
| `transport.wsPath` | No | `/~!orbien` | WebSocket upgrade path (exact match); must match the client exactly, restart to change (reload reports it under requiresRestart) |
| `transport.tcpKeepaliveIdle` | No | `30` | Idle seconds before TCP keepalive probes on accepted client connections; `0` disables keepalive |
| `transport.tcpKeepaliveInterval` | No | `10` | Keepalive probe interval (seconds); `0` keeps the OS default spacing |

`wsPath` must start with `/`, be 2..=128 characters, and contain only URL path characters (no spaces, `?`, `#`, or `%`); a mismatch between the ends fails the upgrade. The obscure default path only cuts scanner noise — it is **not a security boundary**: the login token and TLS are the actual gate, so do not treat changing the path as access control.
