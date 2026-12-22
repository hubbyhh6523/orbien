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
pacing = "off"       # 出口 pacing：off（默认）| auto | 速率如 "32mbps"/"4m"
# pacingQueueTargetMs = 30  # 排队延迟目标（当前 RTT - 基线 RTT）
# pacingCompete = true      # 不向填队列的交叉流量让步；false 时 auto 上限=实测吞吐×1.1
paths = 1            # 多路径候选流数 1..=4，默认 1=单路径现状；>1 时绑多个源端口打洞
# punchPortRange = "21000-21063"  # 打洞 socket 绑在此 UDP 段内（默认不设=临时端口）；公网侧在防火墙/云安全组后时配它并放行该段入方向 UDP，否则探针到不了临时端口、只能 relay；段满回退临时端口并 WARN
# pathProbeIntervalMs = 1000  # 多路径探针间隔（活跃流+一条轮转 trial 流测丢包/RTT）

[p2p.fec]            # KCP 之下 FEC + 乱序重排，两端都开才协商生效
enabled = false      # 默认关=纯 KCP；旧版/未开的对端自动降级纯 KCP
# gen = 16           # 每代源包数 4..=64
# target = 0.001     # 目标残余丢包率（自适应修复包数）
# maxOverhead = 0.5  # 修复开销上限（占一代比例）；干净链路开销仅 17B 头
# reorderMs = 40     # 乱序重排等待上限，0=不等待

[p2p.obfs]           # 数据报包长填充 + 发送抖动，两端都开才协商生效
enabled = false      # 默认关=明文长度原样发送；旧版/未开对端自动降级不填充
# padBuckets = [256, 512, 900, 1250]  # 桶上界：填充到 [原长, 桶] 内随机长度
# jitterMs = 0       # 每包 0..=jitterMs 均匀随机发送延迟，0=关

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
- **版本要求**：直连要求两端客户端与服务端都支持 `p2p-v3` 能力（加密 + per-stream credit 流控，慢消费者只堵自己的 stream）。旧版客户端不会被 broker 配对，不存在降级路径，按 `allowRelay` 回退中继。

## 状态上报与界面

visitor 客户端会把每个 visitor 的状态上报给服务端（能力协商
`p2p-status-v1`，两端都支持才上报；旧服务端/旧客户端不受影响，
只是没有状态显示）：

- **协商中（Negotiating）**：正在打洞/重试，应用连接会等待至多
  `timeoutSecs` 预算。
- **直连（Direct）**：打洞成功，流量走加密的点对点通道，不经
  服务端。徽章旁的毫秒数是直连通道的往返时延（visitor 每 5 秒
  ping 一次测得；刚连上、还没测到时不显示）。
- **中继（Relay）**：打洞失败，已按 `allowRelay` 回退到经服务端
  `remotePort` 中继，功能正常、只是慢一跳。
- **失败（Failed）**：打洞失败且中继关闭或不可用，应用连接被
  断开；60 秒后自动重试直连。

状态在 dashboard 客户端详情页的「P2P visitor」区显示（带上报
时间，`reportedSecsAgo`），API 是客户端列表/详情的
`p2pVisitors` 字段（`read` key 即可读）。客户端断线后状态随
会话清除，不会留下过期的「直连」。桌面端隧道页底部有同样的
只读实时列表；配置页可改 STUN 服务器、`allowRelay`、
`enableUdp` 并只读查看已配置的 visitor（visitor 本身仍在配置
文件里定义，桌面保存不会删除它们）；隧道编辑的高级区可开关
P2P service 标记并填写 `secretKey`（遮罩显示）。

## 包长填充（obfs）的边界

`[p2p.obfs]` 开启后，直连数据报（含 FEC 包与多路径探针）被随机填充到桶内长度，观察者只能看到大小档位、看不到确切包长；`jitterMs` 再给每包加随机发送延迟，模糊精确时序。开销：64 字节小包平均填充到约 160 字节（约 2.5 倍），1200 字节满包约 1226 字节（约 2%）——交互类小包流量付的带宽比例最高。

它只模糊长度与时序：载荷字节不变（KCP 头、开启 FEC 时的 FEC 标记、打洞阶段的探针仍是固定特征），双方 IP、连接时长与总流量也照样可见。它不伪装成任何其他协议，也不是抗 DPI 的保证；威胁模型需要更强伪装时不要指望这一层。抖动发送可能造成数据报乱序，KCP 可容忍，同时开 FEC 时重排窗口能吸收大部分。

## STUN 隐私

配置了 visitor 或标记了 service 的客户端会向 `stunServers`
（默认 Cloudflare 与 Google 的公共 STUN）发送 STUN 查询，对方
能看到你的公网 IP 与查询时间。不想用公共 STUN 就换成自建的，
或写 `stunServers = []` 完全禁用（只用本地接口候选，同一
局域网内足够，跨 NAT 则打不通）。没有 visitor、没标记隧道的
客户端不发任何 P2P/STUN 包。

## 密钥轮换

`secretKey` 泄露或定期轮换时：生成新钥匙
（`openssl rand -base64 32`），service 侧与所有 visitor 侧
同时改成新钥匙并重启/重连。没有双钥匙过渡期：改了一端没改
另一端，握手失败、直连拆除，按 `allowRelay` 回退中继或断开，
不会降级到明文。旧钥匙录下的会话因前向保密仍解不开。

## 多路复用与背压

每个直连通道最多 256 条流。接收端每条流最多排队 64 帧（含 32 帧突发余量），所有流共享 16 MiB 排队预算，每帧按载荷大小计费，最低 2 KiB。出队或释放队列时归还额度。该预算不包括正在解码、已交给应用的帧、发送队列和底层传输缓冲，不能视为进程内存上限。

短时慢流可利用突发余量，其他流及心跳仍能前进。单流队列或共享预算耗尽时，接收端暂停读入，直至消费者释放空间；不丢帧或改变顺序。持续停读仍可能阻塞同通道的其他流。

## Benchmark

`scripts/p2p-benchmark.sh` 在本机起一套临时的服务端 + service
客户端 + visitor + echo 后端，对比 relay 与 direct 两条路径的
往返时延与吞吐：

```shell
cargo build --release --locked
bash scripts/p2p-benchmark.sh
```

默认（含 CI）仅测单连接。手动指定并发梯度：

```shell
BENCH_CONCURRENCY=1,16,64,256 bash scripts/p2p-benchmark.sh
```

各档按顺序分别测 relay、direct。所有连接完成一次预热回显后，每连接
做 `BENCH_ROUNDS`（默认 200）次 64 字节往返。合并该档该路径的全部
RTT 样本，输出样本数、均值、P50（中位数）、P95 和 P99（最近秩），
单位为毫秒。样本少时高分位可能就是最大值。随后复用这些连接，均分
`BENCH_BYTES`（每档每路径总计，默认 16777216，至少为最大并发数），
用总字节数除以全部回显完成的墙钟时间计算聚合 MB/s，不重复计入返程。
高并发也会测到本机调度开销；需要足够的文件描述符和回显线程。
测量异常时非零退出，不为未完整测量的路径输出统计值；不设性能达标阈值。

注意回环（loopback）上 relay 那一跳几乎免费，数字不代表真实
局域网/广域网——direct 甚至可能看起来不更快（KCP + 加密
开销）。CI 里有一个非阻塞的 benchmark job 只报告回环数字作
冒烟信号。真实对比要在局域网跑：服务端放远端
（`SERVER_ADDR=<服务端>:9527 BENCH_EXTERNAL_SERVER=1`），此时
relay 真的跨广域网、direct 留在本地，差距才有意义。

### 手动对照 P0 / P1

在 Actions → **P2P loopback comparison (P0 vs P1)** → **Run workflow**
手动运行（仅 `workflow_dispatch`，独立于 CI）。同一台 Ubuntu 24.04 Runner
上固定 P0 `eebdd533202c13dbf1d54468642a9a8485359273` 和
P1 `6ccf5ef24c750ce9637a27107061f91a9ea9f566`。Node 22 只构建一次
P1 前端，复制同一份资产给 P0；Rust 1.92 分目录以 `--release --locked`
构建 `orbien-client`、`orbien-server`。两版都用触发版本的测量脚本和
回显后端，固定每连接 200 轮、每路径总计 16 MiB。

Linux 本地复测（需要 GNU `timeout`、Python 3；自行确保两目录下的
`orbien` 和 `orbien-server` 对应上述版本、资产和构建设置）：

```shell
P0_BIN_DIR=/path/to/p0/target/release P1_BIN_DIR=/path/to/p1/target/release \
  BENCH_OUT="$(mktemp -d)" bash scripts/p2p-benchmark-compare.sh
```

按 1、16、64、256 各档先 P0 后 P1，每次重启整套进程。不同于直接传
逗号列表，这样不会让上一档尚未回收的直连流占用下一档的 256 个槽位；
visitor 用监听和 Direct 日志判断就绪，不额外开流。每次限时 5 分钟，
失败后继续。输出目录含每版每档的原始 stdout/stderr 和 `summary.md`；
Actions 的 `p2p-comparison` artifact 另含构建日志和 `revisions.txt`
（依次为测量脚本、P0、P1 的提交），保留 14 天。

`Exit` 是该次退出码（通常 124 表示超时），缺二进制记 `missing`。
路径已开始但没输出完整统计记 `failed`，未开始记 `missing`；保留另一条
路径已完成的统计。任一次非零或缺结果均令对照任务失败，不补零、不设
性能阈值。只比较同档同路径且两次均成功的结果。固定顺序单次采样仍受
Runner 负载、缓存、线程调度等影响；不能据此推断 LAN/WAN 性能、统计
显著性或长时间复用时的槽位回收情况。
