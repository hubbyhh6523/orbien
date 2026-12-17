# Rust / Java 消息矩阵

由 `python3 scripts/check-protocol.py --write` 生成；不带参数检查漂移。

Rust 22 类，Java 解码 10 类，Java 未定义 12 类。共享样例 29 组，涉及 6 类。

预期分类：输出相同 16 组，两端字段集合不同 6 组，Rust 额外字段 5 组，Rust 拒绝而 Java 接受 2 组。

Java 列只表示存在解码分支，字段按当前简单命名规则静态提取；不验证类型、默认值、发送行为或连接流程。样例列为用例数量，并非执行结果。

| 消息 | 字节 | Java | 同名字段数 | 仅 Rust 字段 | 仅 Java 字段 | 样例 |
|---|---|---|---:|---|---|---:|
| Login | `A` | 有 | 8 | `capabilities`、`challenge_response`、`client_nonce`、`reconnect_attempt`、`resume_proof` | `auth_digest` | 6 |
| LoginResp | `a` | 有 | 2 | `capabilities`、`resume_token`、`server_proof`、`version` | — | 0 |
| Challenge | `C` | 未定义 | — | — | — | 0 |
| Hello | `H` | 未定义 | — | — | — | 0 |
| NewTunnel | `T` | 有 | 6 | `bandwidth`、`bandwidth_limit_side`、`basic_auth_password`、`basic_auth_user`、`headers`、`healthCheck`、`host_header_rewrite`、`locations`、`maxConnections`、`request_id`、`response_headers`、`route_by_http_user`、`socks5Udp` | — | 5 |
| NewTunnelResp | `t` | 有 | 4 | — | — | 4 |
| CloseTunnel | `X` | 未定义 | — | — | — | 0 |
| ReqDataConn | `Q` | 有 | 0 | — | — | 0 |
| ReqDataConnReject | `q` | 未定义 | — | — | — | 0 |
| NewDataConn | `W` | 有 | 1 | `proof` | `auth_digest`、`timestamp` | 0 |
| StartDataConn | `S` | 有 | 2 | `dst_addr`、`dst_port`、`src_addr`、`src_port`、`udp` | — | 0 |
| Ping | `G` | 有 | 0 | — | `auth_digest`、`timestamp` | 2 |
| Pong | `g` | 有 | 1 | — | — | 4 |
| UdpPacket | `D` | 未定义 | — | — | — | 0 |
| KickOut | `E` | 有 | 1 | — | — | 8 |
| HealthReport | `Y` | 未定义 | — | — | — | 0 |
| PushTunnel | `U` | 未定义 | — | — | — | 0 |
| P2pStatusReport | `Z` | 未定义 | — | — | — | 0 |
| P2pReq | `P` | 未定义 | — | — | — | 0 |
| P2pInfo | `p` | 未定义 | — | — | — | 0 |
| P2pAddr | `N` | 未定义 | — | — | — | 0 |
| P2pReady | `R` | 未定义 | — | — | — | 0 |
