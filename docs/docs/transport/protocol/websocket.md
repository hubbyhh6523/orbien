---
sidebar_position: 2
sidebar_label: WebSocket
title: WebSocket
---

# WebSocket

与 TCP 共用服务端 `listen`。适用于需穿透 HTTP 代理、或仅开放 WebSocket 的网络环境。TLS 配置见 [TLS](../tls.md)。

## 示例

服务端：

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"

[transport]
tcpMux = true
```

客户端：

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9527"

[transport]
protocol = "websocket"
tcpMux = true
heartbeatInterval = -1
```

## 客户端参数

| 参数                            | 必填 | 默认值    | 说明                                       |
|-------------------------------|----|--------|------------------------------------------|
| `transport.protocol`          | 是  | `tcp`  | 固定为 `websocket`（或 `ws`）                  |
| `transport.tcpMux`            | 否  | `true` | TCP 多路复用；需与服务端一致                         |
| `transport.heartbeatInterval` | 否  | `-1`   | 应用心跳间隔（秒）；`-1` 关闭。关闭 `tcpMux` 时自动变为 `30` |
| `transport.heartbeatTimeout` | 否  | `-1` | 心跳超时（秒）；未收到 Pong 则断开。关闭 `tcpMux` 时自动变为 `90`；详见 [TCP 多路复用](../tcp-mux.md) |
| `transport.wsPath` | 否 | `/~!orbien` | WebSocket 升级路径；须与服务端完全一致，改动需重启/重连 |
| `transport.tcpKeepaliveIdle` | 否 | `30` | 物理连接空闲多久（秒）后发 TCP keepalive 探针；`0` 关闭 keepalive |
| `transport.tcpKeepaliveInterval` | 否 | `10` | keepalive 探针间隔（秒）；`0` 用操作系统默认间隔 |

## 服务端参数

| 参数                 | 必填 | 默认值              | 说明               |
|--------------------|----|------------------|------------------|
| `listen`           | 是  | `0.0.0.0:9527`   | 与 TCP 共用监听地址     |
| `transport.tcpMux` | 否  | `true`           | TCP 多路复用；需与客户端一致 |
| `transport.wsPath` | 否 | `/~!orbien` | WebSocket 升级路径（精确匹配）；须与客户端完全一致，改动需重启（reload 报告归入 requiresRestart） |
| `transport.tcpKeepaliveIdle` | 否 | `30` | 接受的客户端连接空闲多久（秒）后发 TCP keepalive 探针；`0` 关闭 keepalive |
| `transport.tcpKeepaliveInterval` | 否 | `10` | keepalive 探针间隔（秒）；`0` 用操作系统默认间隔 |

`wsPath` 必须以 `/` 开头、2..=128 字符，只允许 URL path 字符（无空格、`?`、`#`、`%`），两端不一致时升级会被拒绝。生僻的默认路径只是减少扫描噪音，**不是安全边界**：真正的门是登录 token 与 TLS，不要把改路径当作访问控制。
