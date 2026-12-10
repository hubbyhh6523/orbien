---
sidebar_position: 5
sidebar_label: SOCKS5
title: SOCKS5
---

# SOCKS5

将服务端公网端口作为 SOCKS5 代理入口，由客户端在内网完成握手与拨号。

基于 `protocol = "tcp"`，通过 `[tunnels.plugin]` 启用；须同时配置 `username` 与 `password`。

## 示例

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
name = "socks5"
protocol = "tcp"
remotePort = 9000

[tunnels.plugin]
type = "socks5"
username = "admin"
password = "123456"
```

公网通过代理访问：

```shell
curl --socks5 YOUR_SERVER_IP:9000 -U admin:123456 http://example.com
```

## 参数

| 参数                               | 必填 | 默认值      | 说明                         |
|----------------------------------|----|----------|----------------------------|
| `name`                           | 是  |          | 隧道名称，唯一                    |
| `protocol`                       | 是  |          | 固定为 `tcp`                  |
| `remotePort`                     | 是  |          | 服务端对外监听端口（SOCKS5 入口）       |
| `plugin.type`                    | 是  |          | 固定为 `socks5`               |
| `plugin.username`                | 是  |          | SOCKS5 用户名                 |
| `plugin.password`                | 是  |          | SOCKS5 密码，至少 16 个字符（不足会在启动时警告，未来版本将拒绝） |
| `plugin.allowPrivateTargets`     | 否  | `false`  | 允许访问 loopback / link-local / 私有地址段目标；客户端自身的服务端地址始终拒绝（除非写进 `allowedTargets`） |
| `plugin.allowedTargets`          | 否  | `[]`     | 目标地址白名单：CIDR 或单个 IP，域名解析后的地址命中即放行，优先于所有拒绝规则 |
| `plugin.authMaxFailures`         | 否  | `5`      | 同一来源连续登录失败多少次后锁定；`0` 表示不锁定 |
| `plugin.authLockoutSecs`         | 否  | `600`    | 锁定持续秒数 |
| `plugin.idleTimeoutSecs`         | 否  | `300`    | 转发连接空闲超时秒数；`0` 表示不限制（UDP 关联此时仍有 300 秒上限） |
| `plugin.udpAssociate`            | 否  | `false`  | 启用 UDP ASSOCIATE（见下）；开启后服务端在同一 `remotePort` 上额外监听 UDP |
| `maxConnections`                 | 否  | `0`      | 隧道最大并发连接数；SOCKS5 插件上 `0` 表示默认 64 |
| `transport.bandwidth`            | 否  | `0`      | 带宽上限（Mbps）；`0` 表示不限制       |
| `transport.bandwidthLimitSide`   | 否  | `client` | 限速端：`client` / `server`    |
| `transport.proxyProtocolVersion` | 否  |          | PROXY Protocol：`v1` / `v2` |

## 安全说明

- **目标地址默认只放行公网地址**：非公网地址（loopback、link-local、私有地址段、未指定地址、组播、广播、文档、基准测试、保留、CGNAT 地址段），以及客户端自身的服务端地址，默认一律拒绝；域名会在客户端解析后按解析出的 IP 再检查一次。需要访问内网时，把地址段写进 `plugin.allowedTargets`（例如 `10.0.0.0/8`），或把 `plugin.allowPrivateTargets` 设为 `true`（后者不放行服务端自身地址）。**行为变更**：之前用该代理访问内网的配置，升级后会被拒绝，请按需加白名单或开 opt-in。
- **登录失败会锁定来源地址**：同一来源（服务端传来的访客地址）连续失败 `plugin.authMaxFailures` 次后，该地址的后续连接会被直接丢弃 `plugin.authLockoutSecs` 秒；登录成功会清零计数；失败日志每分钟最多一条。
- **凭据是明文传输的**：SOCKS5 用户名/密码认证本身不加密，访客到服务端端口之间是明文 TCP，路径上的人能看到凭据和代理流量；请使用长随机密码（`openssl rand -base64 24`），不要把入口暴露给不可信网络。TLS 包装 SOCKS5 不是标准协议，主流客户端不支持，本项目不提供。
- **并发与空闲**：每条 SOCKS5 隧道最多同时转发 `maxConnections`（未设置时 64）个连接，满了直接拒绝新连接；转发连接空闲 `plugin.idleTimeoutSecs` 秒后断开。

## UDP ASSOCIATE

`plugin.udpAssociate = true` 后，客户端可通过该代理发 UDP 数据报（DNS、QUIC、游戏等）。实现是端到端的：服务端在同一 `remotePort` 上额外监听 UDP，数据报经隧道转发到客户端插件，由插件按关联转发到目标；回复沿原路返回，SOCKS UDP 头里是真实目标地址。**默认关闭**，因为开启会在服务端公网端口多开一个 UDP 监听面；只用 TCP 的部署不要开。

安全边界（不是开放 UDP 中继）：

- 关联只能在用户名/密码认证成功后建立，并绑定 TCP 控制连接的生命周期：控制连接关闭、出错或关联空闲超时（`plugin.idleTimeoutSecs`，设为 `0` 时 UDP 关联仍有 300 秒上限），关联立即拆除。
- 只接受来自已认证关联访客地址的数据报：访客 IP 必须与 TCP 控制连接的来源 IP 一致；ASSOCIATE 请求带了具体 UDP 端口则精确匹配，带 `0.0.0.0:0` 则首个该 IP 的数据报钉住端口。无关联的数据报直接丢弃、不回包，不会被用来做反射/放大。
- 每个数据报的目标都过与 TCP 相同的目标策略（`allowedTargets` / 服务端自身地址拒绝 / 非公网地址默认拒绝）；域名目标逐数据报解析、按解析出的 IP 检查，不缓存解析结果。
- 限额：关联数受会话上限（`maxConnections`，默认 64）与每来源 16 个双重约束；单个数据报上限 16 KiB（访客方向还受服务端 `udpPacketSize` 约束，默认 1500 字节，超限丢弃——需要大包时调大服务端 `udpPacketSize`）；每关联每方向 1000 包/秒；服务端侧另有 UDP 隧道的 visitor 表与 per-source/per-tunnel pps 限额。超限一律静默丢弃。
- 分片数据报（FRAG ≠ 0）直接丢弃（RFC 1928 允许不支持分片重组）；需要分片的客户端请改用 TCP 或调小包长。
- 服务端 token 策略若配置了 `allowedProtocols`，开启 UDP 的隧道还必须包含 `"udp"`，否则注册被拒绝。服务端或客户端任一端为旧版（无 `socks5-udp-v1` 能力协商）时，ASSOCIATE 明确回 CommandNotSupported，不会出现回复成功但数据报黑洞。

注意：UDP 数据报本身不加密、源地址可伪造；上面的源 IP 绑定与不回包规则把风险限制在「伪造者能往已认证访客的关联里注入数据报」这一层（回复只发给真实访客地址）。不要在不可信网络上开启。
