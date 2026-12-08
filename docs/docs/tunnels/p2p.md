---
sidebar_position: 7
---

# P2P 直连隧道

两个客户端可以经服务端 broker 交换候选地址、STUN 打洞建立直连，流量不经服务端中继。适合大文件同步、备份等高吞吐场景；打洞失败时按配置回退到服务端 relay。

:::danger 直连通道尚未加密
当前版本的直连通道**不加密**，且被标记的隧道接受任何知道 session id 与隧道名的已登录客户端直连。配对密钥与加密在后续版本落地；在此之前**只在可信网络上标记隧道、配置 visitor**。
:::

## 角色

- **Service 侧**：把一条已有隧道标记为 P2P service，另一台客户端就能直连到它的本地后端。未标记的隧道永远拒绝配对（在上报候选地址之前就拒绝）。
- **Visitor 侧**：配置一个本地监听入口，应用连进来后，连接经直连通道到达对端 service 的后端。一条直连通道复用多条应用连接。

## 配置

Service 侧（被访问的客户端）：

```toml
[[tunnels]]
name = "ssh"
protocol = "tcp"
service = "127.0.0.1:22"
remotePort = 9000          # relay 模式仍用这个端口
p2p = { service = true }   # 允许 P2P 直连到 127.0.0.1:22
```

Visitor 侧（发起访问的客户端）：

```toml
[p2p]
# stunServers 不写 = 默认列表（stun.cloudflare.com:3478、
# stun.l.google.com:19302）；写 [] = 不用 STUN，只用本地
# 接口候选（同一局域网内足够）。
# stunServers = ["stun.example.com:3478"]
timeoutSecs = 10     # 一次协商的总预算：STUN + broker + 打洞共享
enableUdp = true     # 直连只走 UDP 打洞 + KCP，没有 TCP connect 路径
allowRelay = true    # 打洞失败时回退 relay

[[p2p.visitors]]
name = "ssh-remote"
protocol = "tcp"                 # tcp（默认）或 udp，须与 service 隧道种类匹配
bindAddr = "127.0.0.1"           # 本地监听地址，默认 loopback
bindPort = 2222
peerSessionId = "<service 客户端的 session id，面板可见>"
tunnelName = "ssh"
relayAddr = "server.example.com:9000"  # relay 回退目标：服务端 + remotePort
# allowRelay = false             # 可覆盖全局 allowRelay
```

之后 `ssh -p 2222 user@127.0.0.1` 就经直连到达对端的 22 端口（打洞成功时）。

要点：

- `peerSessionId` 是 service 客户端的 session id（dashboard 客户端列表可见）。只要那台客户端保留自己的配置目录，id 跨重连稳定。
- visitor 的 `protocol = "udp"` 到达 `udp` 隧道，数据报边界端到端保留；`tcp` visitor 到达 `tcp`/`http`/`https`/`tcpmux` 隧道的本地后端（原始字节流，不做 HTTP 路由）。
- 插件隧道（socks5 / tls-term）不能标记为 P2P service，启动即拒绝——直连会绕过插件直达后端。
- 服务端总闸 `allowP2p`（默认开，启动时读取）设为 `false` 可拒绝一切配对。

## 协商与回退

visitor 启动后主动协商，状态机 `Negotiating → Direct / Relay`：

1. 经 broker 与对端交换候选地址（STUN 公网地址 + 本地接口地址；STUN 查询与打洞用同一个 socket，NAT 映射一致）。
2. 双方同时向对方候选地址发探针打洞。候选先过滤：loopback / link-local / 组播等永不作为目标；私有地址段只在双方被服务端观测到同一公网 IP（同一 NAT/局域网）时才允许。
3. 打洞成功后建立 KCP 通道并交换 hello（校验隧道名与协议种类），应用连接在此通道上复用。
4. 失败则退避重试（1/2/4/8/16 秒，最多 5 次），之后进入 Relay（`allowRelay = true` 且配了 `relayAddr` 时，连接经服务端 `remotePort` 中继）或 Failed，60 秒后重新尝试直连。直连通道断开（对端消失、NAT 映射变化、15 秒无任何帧）会立即重新协商。
5. `allowRelay = false` 时打洞失败直接断开应用连接，永不中继。
6. 一次协商的总时间不超过 `timeoutSecs`（默认 10 秒）；应用连接在协商期间会等待至多这个预算，超时后按 relay 策略处理。

双层对称 NAT（symmetric NAT）通常打不通，这是预期行为：保持 `allowRelay = true` 并配好 `relayAddr`，隧道照常可用，只是走中继。

## 隐私与计量

- **IP 披露**：直连双方互相知道对方的公网 IP（同局域网时还有局域网 IP）。不接受就不要标记隧道 / 配置 visitor；服务端 `allowP2p = false` 可全局关闭。
- **流量不经服务端**：直连流量不计入服务端的流量统计与限流（`maxBandwidthMbps` 等运营商上限对直连无效），服务端审计也看不到直连连接。
- **未加密**：见页首警告。直连字节在路径上是明文，broker 替换候选地址即可中间人——加密落地前仅限可信网络。
