---
sidebar_position: 4
sidebar_label: HTTPS
title: HTTPS
---

# HTTPS

通过域名将内网服务暴露到公网。服务端需开启域名入口，见 [域名](./domains.md)。

`domains` 必填且非空：可写完整域名（如 `web.example.com`），或无 `.` 的短前缀（如 `web`，需服务端 `rootDomain`）。不支持通配符。

两种模式：

- **透传**：按 SNI 转发，证书在内网 HTTPS 服务上
- **TLS 终止**：客户端插件 `tls-term` 终止 TLS，再转发到本地 HTTP服务

## 示例：透传

服务端：

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"
httpsGwPort = 443
```

客户端：

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9527"

[[tunnels]]
name = "web-ssl"
protocol = "https"
service = "127.0.0.1:443"
domains = ["web.example.com"]
```

将 `web.example.com` 解析到服务端 IP 后访问：

```shell
curl https://web.example.com
```

## 示例：TLS 终止

客户端终止 TLS，后端只需提供 HTTP：

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9527"

[[tunnels]]
name = "https-term"
protocol = "https"
domains = ["web.example.com"]

[tunnels.plugin]
type = "tls-term"
service = "127.0.0.1:80"
certFile = "/path/to/cert.pem"
keyFile = "/path/to/key.pem"
```

`certFile` / `keyFile` 可省略，省略时使用临时自签证书（浏览器会提示不受信任）。启用插件后使用 `plugin.service` 指向本地 HTTP，不再使用隧道级 `service`，且不可配置 PROXY Protocol。

## 示例：TLS 终止时改写 Host

在 `tls-term` 下，转发到本地 HTTP 前改写 `Host`：

```toml
[[tunnels]]
name = "https-term"
protocol = "https"
domains = ["web.example.com"]

[tunnels.plugin]
type = "tls-term"
service = "127.0.0.1:80"
certFile = "/path/to/cert.pem"
keyFile = "/path/to/key.pem"
hostHeaderRewrite = "127.0.0.1"
```

## 示例：TLS 终止时追加请求头

在 `tls-term` 下，向本地 HTTP 追加自定义请求头：

```toml
[[tunnels]]
name = "https-term"
protocol = "https"
domains = ["web.example.com"]

[tunnels.plugin]
type = "tls-term"
service = "127.0.0.1:80"
certFile = "/path/to/cert.pem"
keyFile = "/path/to/key.pem"

[tunnels.plugin.requestHeaders.set]
X-From = "orbien"
```

## 参数

| 参数                               | 必填 | 默认值         | 说明                                                    |
|----------------------------------|----|-------------|-------------------------------------------------------|
| `name`                           | 是  |             | 隧道名称，唯一                                               |
| `protocol`                       | 是  |             | 固定为 `https`                                           |
| `service`                        | 条件 |             | 本地服务地址（透传必填），如 `127.0.0.1:443`                       |
| `domains`                        | 是  |             | 域名列表，至少一个；完整域名或无 `.` 的前缀（前缀需服务端 `rootDomain`） |
| `plugin.type`                    | 否  |             | `tls-term`：客户端终止 TLS                                |
| `plugin.service`                 | 条件 |             | `tls-term` 时必填，如 `127.0.0.1:80`                       |
| `plugin.certFile`                 | 否  |             | 证书路径；空则临时自签                                           |
| `plugin.keyFile`                 | 否  |             | 私钥路径；空则临时自签                                           |
| `plugin.hostHeaderRewrite`       | 否  |             | 改写转发到本地服务的 Host；空表示不改                                 |
| `plugin.requestHeaders.set`      | 否  |             | 向后端追加请求头，键值对                                          |
| `transport.bandwidth`            | 否  | `0`         | 带宽上限（Mbps）；`0` 表示不限制                                 |
| `transport.bandwidthLimitSide`   | 否  | `client`    | 限速端：`client` / `server`                               |
| `transport.proxyProtocolVersion` | 否  |             | PROXY Protocol：`v1` / `v2`（`tls-term` 不可用）            |

## 网关行为

透传模式下服务端不解密流量，只读 ClientHello 里的 SNI 选路由，再把字节原样转发给后端。

- **ClientHello 超时**：服务端在 `[limits]` 用 `httpsClientHelloTimeoutSecs`（默认 `10`，单位秒）限制读取 ClientHello 的时间；超时后连接直接关闭。设为 `0` 表示不限时（`orbien-server --check-config` 会给出警告）。一个字节一个字节慢慢发的客户端同样受这个总时限约束。
- **多记录 ClientHello**：ClientHello 拆到多个 TLS 记录里也接受，最多重组 64 KiB；超过则拒绝。单个记录仍不得超过 16 KiB。
- **SNI 归一化**：路由用的名字先转小写、去掉尾部的点，再按 DNS 规则校验（单个 label 最多 63 字符、总长最多 253、只允许字母数字与连字符，punycode 可用）；不合格的名字按无效 ClientHello 处理，多个名字时跳过不合格的、用第一个合格的。注册域名同样校验：过长或含非法字符的域名注册时直接拒绝。
- **统一失败行为**：未知域名、缺失 SNI、无效 ClientHello、隧道不可用（客户端已断开、后端不健康、后端连不上）对访问者看起来完全一样：连接直接关闭，不返回任何字节。原因只记在服务端：一条日志与 `orbien_https_gateway_failures_total{reason}` 计数器（`reason` 为 `https_no_match` / `https_no_sni` / `https_invalid_hello` / `https_tunnel_unavailable` / `https_conn_cap` 之一），SNI 不会出现在日志或指标 label 里。
- **并发上限**：`[limits]` 的 `httpsGwMaxConnsPerIp`（默认 `64`）限制同一来源 IP 的并发网关连接，`httpsGwMaxConnsPerRoute`（默认 `256`）限制同一隧道的并发连接；超出时连接直接关闭。设为 `0` 表示不限。
- **ECH**：Encrypted Client Hello 只看外层 ClientHello 的 SNI 路由；外层没有 SNI 时按缺失 SNI 处理。服务端不解密 ECH。
- **证书重叠**：两个后端不要用重叠的证书（如通配符证书覆盖了对方的域名），否则浏览器可能把两个域名的 HTTP/2 连接复用到同一个后端，走到错误的服务。
- **PROXY Protocol 回后端**：客户端配 `transport.proxyProtocolVersion = "v1"` / `"v2"` 时，连上本地后端后先写 PROXY 头（访客地址来自服务端的 `StartDataConn`），再转发 ClientHello 及后续字节；`tls-term` 模式不可用。
- **健康门禁**：后端被健康检查标为 `unhealthy` 时新连接直接关闭；`unknown` 不拦截。加入后端后空闲超时仍按 `limits.idleTimeoutSecs` 执行。
