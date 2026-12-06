---
sidebar_position: 1
sidebar_label: TCP
title: TCP
---

# TCP

将内网 TCP 服务映射到服务端公网端口。

## 示例：穿透 SSH

服务端：

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"
```

客户端：

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9527"

[[tunnels]]
name = "ssh"
protocol = "tcp"
service = "127.0.0.1:22"
remotePort = 9000
```

外网访问：

```shell
ssh -p 9000 user@YOUR_SERVER_IP
```

## TCPMUX：多个 TCP 服务共享一个端口

多个 TCP 隧道可以注册在同一个服务端端口上，访问者先发送一行前缀
`ORBIEN-TCPMUX <隧道名>\n`，服务端按隧道名把连接路由到对应后端，
前缀本身不会转发给后端。完整线协议见 `doc/tcpmux-protocol.md`。

客户端：

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9527"

[[tunnels]]
name = "svc-a"
protocol = "tcpmux"
service = "127.0.0.1:8001"
remotePort = 9000

[[tunnels]]
name = "svc-b"
protocol = "tcpmux"
service = "127.0.0.1:8002"
remotePort = 9000
```

访问：

```shell
# 先发前缀行，再发业务数据；前缀后的字节原样转发给后端
printf 'ORBIEN-TCPMUX svc-a\n' | nc YOUR_SERVER_IP 9000
```

注意：

- 隧道名全局唯一（跨会话）：已被其他会话注册的名字会被拒绝，
  同一会话重复注册同一名字会原子替换旧路由。
- 前缀错误（格式不对、超长、未知名字）或连接后
  `limits.tcpMuxPrefixTimeoutSecs`（默认 10 秒）内未发前缀，
  连接会被静默关闭，不返回任何字节。
- 前缀里只有名字，没有鉴权：知道名字就能连到后端，
  名字不能当作密钥；需要鉴权请由后端自己做，或用 #15 的拒绝列表。
- `remotePort` 是共享端口；面板上 tcpmux 隧道显示为共享端口，
  注册期间状态为 online。
- 服务端 `allowedProtocols` 白名单须包含 `"tcpmux"` 才能接受该协议。

## 参数

| 参数                               | 必填 | 默认值         | 说明                          |
|----------------------------------|----|-------------|-----------------------------|
| `name`                           | 是  |             | 隧道名称，唯一                     |
| `protocol`                       | 是  |             | 固定为 `tcp`                   |
| `service`                        | 是  |             | 本地服务地址，如 `127.0.0.1:22`    |
| `remotePort`                     | 是  |             | 服务端对外监听端口                   |
| `transport.bandwidth`            | 否  | `0`         | 带宽上限（Mbps）；`0` 表示不限制       |
| `transport.bandwidthLimitSide`   | 否  | `client`    | 限速端：`client` / `server`     |
| `transport.proxyProtocolVersion` | 否  |             | PROXY Protocol：`v1` / `v2`  |
