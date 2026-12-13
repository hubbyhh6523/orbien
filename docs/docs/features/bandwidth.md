---
sidebar_position: 4
sidebar_label: 带宽限制
title: 带宽限制
---

# 带宽限制

按隧道限制转发带宽。配置在 `[[tunnels]]` 的 `transport` 下。

- `bandwidthLimitSide = "client"`：在客户端限速（默认）
- `bandwidthLimitSide = "server"`：在服务端限速

`bandwidth` 为数字，单位固定为Mbps（如 `2`、`0.5`）。`0` 表示不限制。

## 示例：客户端限速

```toml
# orbien.toml
[[tunnels]]
name = "web"
protocol = "tcp"
service = "127.0.0.1:80"
remotePort = 9000
transport.bandwidth = 2
transport.bandwidthLimitSide = "client"
```

## 示例：服务端限速

```toml
# orbien.toml
[[tunnels]]
name = "web"
protocol = "tcp"
service = "127.0.0.1:80"
remotePort = 9000
transport.bandwidth = 0.5
transport.bandwidthLimitSide = "server"
```

## 参数

| 参数                             | 必填 | 默认值      | 说明                          |
|--------------------------------|----|----------|-----------------------------|
| `transport.bandwidth`          | 否  | `0`      | 带宽上限（Mbps）；`0` 表示不限制       |
| `transport.bandwidthLimitSide` | 否  | `client` | 限速端：`client` / `server`     |

## 运营商上限（服务端强制，#5）

客户端的限速只是“请求”：客户端选 `client` side、或根本不限速时，服务端默认不限速。运营商想真正管住带宽和并发，要在**服务端**配置上限——客户端关不掉、也抬不高。生效速率取所有已设置上限的最小值（客户端 `server` side 的值、全局上限、该 token 的上限）。

```toml
# orbien-server.toml
[limits]
# 全局带宽上限（Mbps），所有隧道共用此上限；0 = 不限速（默认）。
maxBandwidthMbps = 8
# 每条 TCP 隧道的并发连接上限；默认 1024，设为 0 可关闭此上限。
maxTcpConnsPerTcpTunnel = 1024

[[auth.token_policies]]
token = "tok-xxx"
# 该 token 的带宽上限（Mbps）与每隧道并发连接上限；0 = 不限。
maxBandwidthMbps = 4
maxConnectionsPerTunnel = 10
```

- **只有 `server` side 是安全控制**：`client` side 的限速由客户端自己执行，服务端只在注册时记一条日志；恶意或改过的客户端可以无视它。运营商要限速必须配服务端上限。
- **突发**：令牌桶的突发量等于 1 秒的速率（8 Mbps 下为 1 MB），桶初始是满的；短时间测量会把突发算进去，测吞吐请先打满一个突发、或用 ≥ 20 秒的窗口。
- **公平性**：同一条隧道的全部连接共享一个令牌桶，没有每连接公平排队；一条连接可以占满整条隧道的带宽。
- **两端同时限速**：客户端和服务端各有一个令牌桶，串联生效，慢的那个说了算，不会双重记账。
- **重载语义**：全局 `[limits]` 上限只在启动时生效，改了要重启（与 #6/#9 的网关上限相同）；`token_policies` 的上限随配置重载生效（重载会重建访问策略）。
- **并发连接**：客户端的 `maxConnections` 现在对 TCP/HTTP/HTTPS/TCPMUX 都生效（之前只对 UDP 生效）：TCP 超限时接受后立即静默关闭，HTTP 超限返回 503，HTTPS/TCPMUX 超限静默关闭；每条路由的实际上限取客户端值、token 上限、网关运营商上限三者的最小值（`0` 表示该层不限）。UDP 的 `maxConnections` 仍按 #14 的规则（运营商 `maxUdpVisitorsPerTunnel` 优先）。
- **Token 连接计数**：面板 Tokens 页的 `active_conns` 现在显示每个 token 正在使用的连接数（之前恒为 0）；UDP 没有连接，只有访客会话，不计入。

服务端收到非法的带宽值会直接拒绝：客户端发来的 `bandwidth` 为负数或非有限值时注册失败；服务端配置里 `limits.maxBandwidthMbps` 或 token 的 `maxBandwidthMbps` 为负数或非有限值时启动与 `--check-config` 直接报错。
