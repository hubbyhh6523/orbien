---
sidebar_position: 7
---

# P2P 直连隧道

两个客户端可以经服务端 broker 交换候选地址、STUN 打洞建立直连，流量不经服务端中继。适合大文件同步、备份等高吞吐场景；打洞失败时按配置回退到服务端 relay。

:::info 直连通道已加密
直连通道在传输任何应用字节之前先做 Noise NNpsk0 握手：双方必须持有同一把 `secretKey`，握手同时完成双向认证与会话密钥协商（临时 X25519，前向保密）。密钥不对、消息被篡改、或对端是旧版明文客户端，握手都会失败、通道直接拆除，没有明文回退。服务端即使替换候选地址，也只能把客户端配到一个不知道密钥的端点，读不了也改不了直连流量。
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
# 允许 P2P 直连到 127.0.0.1:22。secretKey 必填：base64 编码的
# 32 字节随机数，用 `openssl rand -base64 32` 生成；visitor 侧
# 必须填同一把。持有这把钥匙就能直达后端，按密码保管，
# 每条隧道用不同的钥匙。
p2p = { service = true, secretKey = "<openssl rand -base64 32 的输出>" }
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
secretKey = "<与 service 侧相同的钥匙>"
relayAddr = "server.example.com:9000"  # relay 回退目标：服务端 + remotePort
# allowRelay = false             # 可覆盖全局 allowRelay
```

之后 `ssh -p 2222 user@127.0.0.1` 就经直连到达对端的 22 端口（打洞成功时）。

要点：

- `peerSessionId` 是 service 客户端的 session id（dashboard 客户端列表可见）。只要那台客户端保留自己的配置目录，id 跨重连稳定。
- visitor 的 `protocol = "udp"` 到达 `udp` 隧道，数据报边界端到端保留；`tcp` visitor 到达 `tcp`/`http`/`https`/`tcpmux` 隧道的本地后端（原始字节流，不做 HTTP 路由）。
- 插件隧道（socks5 / tls-term）不能标记为 P2P service，启动即拒绝——直连会绕过插件直达后端。
- `secretKey` 是 base64 编码的 32 字节随机数（`openssl rand -base64 32`），不支持口令：它是直连路径上唯一的认证凭据，人选的口令可以从抓到的握手离线猜。标记了 `service = true` 却没填（或填错）`secretKey` 是配置错误，启动即拒绝；visitor 同理（纯 relay 的 visitor 除外）。旧版本只写了 `service = true` 的配置升级后需要补上 `secretKey`，并把同一把钥匙填到 visitor 侧。
- 服务端总闸 `allowP2p`（默认开，启动时读取）设为 `false` 可拒绝一切配对。

## 协商与回退

visitor 启动后主动协商，状态机 `Negotiating → Direct / Relay`：

1. 经 broker 与对端交换候选地址（STUN 公网地址 + 本地接口地址；STUN 查询与打洞用同一个 socket，NAT 映射一致）。
2. 双方同时向对方候选地址发探针打洞。候选先过滤：loopback / link-local / 组播等永不作为目标；私有地址段只在双方被服务端观测到同一公网 IP（同一 NAT/局域网）时才允许。
3. 打洞成功后建立 KCP 通道，先做 Noise NNpsk0 握手（隧道名绑进握手 prologue，同一把钥匙也不能跨隧道重放），再在加密通道内交换 hello（校验隧道名与协议种类），应用连接在此通道上复用。握手失败（密钥不对、对端是旧版明文客户端）按协商失败处理：退避重试，或按 `allowRelay` 回退中继——中继走服务端控制通道，与直连失败的语义一致，不会因为密钥错误悄悄建立明文直连。
4. 失败则退避重试（1/2/4/8/16 秒，最多 5 次），之后进入 Relay（`allowRelay = true` 且配了 `relayAddr` 时，连接经服务端 `remotePort` 中继）或 Failed，60 秒后重新尝试直连。直连通道断开（对端消失、NAT 映射变化、15 秒无任何帧）会立即重新协商。
5. `allowRelay = false` 时打洞失败直接断开应用连接，永不中继。
6. 一次协商的总时间不超过 `timeoutSecs`（默认 10 秒）；应用连接在协商期间会等待至多这个预算，超时后按 relay 策略处理。

双层对称 NAT（symmetric NAT）通常打不通，这是预期行为：保持 `allowRelay = true` 并配好 `relayAddr`，隧道照常可用，只是走中继。

## 隐私与计量

- **IP 披露**：直连双方互相知道对方的公网 IP（同局域网时还有局域网 IP）。不接受就不要标记隧道 / 配置 visitor；服务端 `allowP2p = false` 可全局关闭。
- **流量不经服务端**：直连流量不计入服务端的流量统计与限流（`maxBandwidthMbps` 等运营商上限对直连无效），服务端审计也看不到直连连接。
- **加密与认证**：直连通道经 Noise NNpsk0 握手加密（ChaChaPoly）并双向认证，临时密钥提供前向保密，之后 `secretKey` 泄露也解不开录下的旧会话。`secretKey` 保护的是直连路径：服务端仍能看到配对元数据（session id、隧道名、候选地址），也仍能拒绝或拖延配对；它不能证明对端客户端的身份超出「持有这把钥匙」——钥匙泄露等于任何人可直达后端，请按密码保管并定期轮换（两端同时改）。
- **版本要求**：直连要求两端客户端与服务端都支持 `p2p-v2` 能力。旧版客户端（明文直连）不会被 broker 配对，不存在降级到明文的路径。
