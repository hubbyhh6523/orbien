# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 并采用 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added
- **P2P 直连打通：visitor 入口 + 状态机 + relay 回退**（#7，切片 2）：客户端新增 `[p2p]` 配置段（`stunServers` 默认 `stun.cloudflare.com:3478` + `stun.l.google.com:19302`，显式写 `[]` 表示不用 STUN、只用本地接口候选；`timeoutSecs` 默认 10，一次协商的 STUN + broker + 打洞共享这个总预算；`enableUdp` 默认开；`allowRelay` 默认开）与 `[[p2p.visitors]]` 入口（本地监听 `bindAddr`/`bindPort`，`peerSessionId` + `tunnelName` 指定对端已标记的隧道，`protocol` tcp/udp 须与隧道种类匹配，`relayAddr` 为回退中继目标即服务端加该隧道 `remotePort`）。之前没有任何生产代码发起配对（只有响应方半成品）；现在 visitor 主动经 broker 协商：STUN 查询与打洞用同一个 socket（NAT 映射一致，之前 STUN 用一次性 socket 且打洞试图 bind 公网地址，NAT 后必失败），同时广播本地接口地址（同局域网可直连、无 STUN 也行）；角色由 broker 的 responder 标记决定（之前拿 session id 与对方观测地址比大小，双方可能朝自己的候选打洞）；对端候选先过滤（loopback/link-local/组播/文档段永不作为目标，私有地址段只在双方被观测到同一公网 IP 即同一 NAT/局域网时允许，候选/探针数量有上限）。直连只走 UDP 打洞 + KCP，**明文 TCP connect 路径已删除**（它会向对端给的任意地址发起连接且不验身份）；TCP 隧道承载在 KCP 流上，一条直连通道以流复用承载多条应用连接，UDP visitor 的数据报边界端到端保留，hello 帧由通道消费、不会漏进本地 UDP 后端。状态机 `Negotiating → Direct / Relay`：失败退避重试（1/2/4/8/16 秒、最多 5 次）后进入 Relay 或 Failed、60 秒后重试直连；通道断开或 15 秒无帧立即重新协商；`allowRelay = false` 时打洞失败直接断开、永不中继；broker 拒绝（未知 peer、限速、总闸关闭）现在回送 `P2pInfo.error` 让 visitor 立即失败，不再等满预算。**行为变更**：无默认行为变化（不配 visitor、不标记隧道就不发任何 P2P 包；桌面端保存保留手写的 `[p2p]` 段）；**直连通道仍未加密**，标记的隧道接受任何知道 session id 与隧道名的已登录客户端直连，加密是切片 3——在此之前只在可信网络使用；直连流量不经服务端，不计入流量统计与运营商限流，双方互相披露公网 IP（文档已写明）。新增 netns NAT E2E `19-p2p-nat.sh`（双 cone 期望 Direct、一侧 NAT、同 LAN 无 STUN、双 symmetric 期望 Relay 回退）进 CI 矩阵。状态上报/UI/benchmark 是切片 4，不在本 PR 内。
- **推送隧道的 UI**（#10，切片 3，本 issue 最后一块）：dashboard 客户端详情页新增「推送隧道」表单（新建/替换两种模式，tcp/udp/http/https/tcpmux，含域名、路径、BasicAuth 与 Host 改写；密码遮罩、只写不读、提交后立即从表单清除），失败按状态码说明原因（501 旧版客户端、403 客户端拒绝、409 同名已存在、404 离线、504 超时）；隧道列表与客户端详情里的推送隧道带「服务端推送」标记（`origin` 字段切片 2 已有）。桌面端配置页新增「服务端推送隧道」面板：`allowServerTunnels` 开关（开启时显示警告）与 allow-list 编辑框（与配置文件同一套解析校验，写错保存时直接报错指出哪一项，不静默丢弃；留空 = 仅 loopback）；连接期间被推送的隧道出现在隧道页底部的只读列表（名称、协议、远程 → 本地），不能在桌面端编辑/删除，也不会被保存进配置文件，断线或保存重启即消失。**行为变更**：无默认行为变化（opt-in 仍默认关）；桌面端在隧道页保存时也会应用配置页的 opt-in 开关与 allow-list，不再只认配置文件里的旧值。#10 至此全部完成。
- **服务端推送隧道**（#10，切片 2）：自动化现在可以通过 Dashboard API 让已连接的客户端注册、替换、移除隧道，不用改客户端的 `orbien.toml`：`POST /api/v1/clients/:sessionId/tunnels` 新建（同名已存在 409）、`PUT /api/v1/clients/:sessionId/tunnels/:name` 替换推送的隧道（不存在则新建，替换失败旧隧道继续工作），移除仍用 `DELETE /api/v1/tunnels/:name`（删推送隧道时客户端那边的条目一并删掉；删配置隧道维持原来的踢出语义）。请求体与客户端自发注册的字段相同（tcp/udp/http/https/tcpmux 都支持，含 `healthCheck`），没有插件字段——推送的隧道永远不能选择或配置插件（socks5 / tls-term），请求体出现 `plugin` 等未知字段直接 400；`basicAuthPassword` 只写不读，不出现在任何 GET、日志与审计事件里。需要 `read-write` API key 或 dashboard 会话（`read` key 403）；调用等注册结果最多 10 秒（超时 504）；未知或离线会话 404，不排队；老客户端返回 501 且服务端不会把推送消息发给它；token 策略、域名所有权与运营商限额对推送隧道同样生效。隧道列表每条新增 `origin` 字段（`config` / `pushed`）；每次创建、替换、移除都记审计事件。客户端侧三道防线：`allowServerTunnels` opt-in 默认关（没开的客户端明确拒绝，API 返回 403；改开关需重启或重连）、`serverTunnelAllowList` 目标名单（默认只有 loopback，拨号时按解析后的地址检查，主机名改解析到名单外也会被拒）、推送不能占用配置文件里已有的隧道名（反过来 `--watch` 把同名写进配置文件时配置赢）。推送的隧道随会话结束：断线、重连、重启后消失，不写回配置文件，自动化需自己重新推送；桌面端默认不接受（需手写配置开启），推送的隧道在桌面 UI 里不可见、保存重启即消失。E2E `17-push-tunnel.sh` 覆盖创建/替换/拒绝/删除/离线/read key。**行为变更**：无已有行为变化（新接口、新配置项，默认全关）；协议新增 `PushTunnel` 消息与 `push-tunnel-v1` 能力协商，只发给通告了该能力的客户端。UI（dashboard 推送表单、桌面端开关）是切片 3，不在本 PR 内。
- **面板累计流量展示**（#5，切片 3，本 issue 最后一块）：隙道详情页现在显示自启动以来的累计流量（`totalTrafficIn` / `totalTrafficOut`）与累计连接数（`connectionsTotal`），并按 2 秒轮询算出实时速率（入站/出站 B/s）；计数器下降时（例如服务端重启后计数器归零）速率按 0 显示，不会变负。监控页的流量面板之前标着“今日”，实际显示的已经是累计值（切片 1 改了语义），现在标签改为“累计流量”。隧道列表仍显示当日流量。#5 至此全部完成。
- **运营商侧限流**（#5，切片 2）：服务端现在能真正管住带宽与并发，客户端关不掉、抬不高。`[limits]` 新增 `maxBandwidthMbps`（全局带宽上限，默认 0 = 不限）与 `maxTcpConnsPerTcpTunnel`（每条 TCP 隧道的并发连接上限，默认 0 = 不限）；`[[auth.token_policies]]` 新增 `maxBandwidthMbps` 与 `maxConnectionsPerTunnel`（每 token 的上限，默认 0 = 不限，随配置重载生效）。生效值取所有已设置上限的最小值（客户端 `server` side 的值、全局上限、token 上限）；客户端选 `client` side 或不限速时服务端照样限。客户端的 `maxConnections` 现在对 TCP/HTTP/HTTPS/TCPMUX 都生效（之前只对 UDP 生效）：TCP 超限时接受后立即静默关闭，HTTP 超限返回 503，HTTPS/TCPMUX 超限静默关闭；每条路由的实际上限取客户端值、token 上限、网关运营商上限三者的最小值。面板 Tokens 页的 `active_conns` 现在显示每个 token 的实时连接数（之前恒为 0；UDP 没有连接，不计入）。E2E `16-operator-limits.sh` 覆盖吞吐、并发拒绝与 token 计数。**行为变更**：`maxConnections` 之前对 TCP/HTTP/HTTPS/TCPMUX 完全没用，现在生效——只有显式设置了该值的隧道会受影响（默认 0 = 不限）；运营商一旦设置 `maxBandwidthMbps`，所有隧道都会被限速，哪怕客户端没要求限速；两端同时限速是串联的两个令牌桶，慢的那个说了算；全局 `[limits]` 上限只在启动时生效（与 #6/#9 的网关上限相同），token 上限随访问策略重载生效。切片 3（面板累计流量展示）不在本 PR 内。
- **流量统计改为累计计数器并实时更新**（#5，切片 1）：`/metrics` 的 `orbien_traffic_*_bytes_total` 与 `orbien_proxy_traffic_*_bytes_total`、API 的 `totalTrafficIn` / `totalTrafficOut`（`system/info`、`system/stats`、`TunnelInfo`）现在是自启动以来累计值，隧道重新注册（即使换协议）也不清零；新增 `orbien_connections_total` / `orbien_proxy_connections_total{proxy}` 与 API 的 `connectionsTotal`（自启动以来累计接受的连接数，失败的 accept 不计入）；长连接的字节数约每 1 秒刷新一次，连接异常结束时已传输的字节数也会被计入（之前只在连接关闭时才记，异常结束可能丢数）；已关闭隧道的统计条目保留 24 小时后清理（上限仍为 4096 条）。`/metrics` 的同族样本现在集中输出，CI 新增 `promtool check metrics` 校验与 E2E `15-accounting.sh`。**行为变更**：之前 `_total` 导出的是当日值（午夜清零），现在是累计值（重启清零、不落盘）；`rate()` / `increase()` 不受影响，依赖“午夜清零”的监控请改用 API 的 `todayTrafficIn` / `todayTrafficOut`；`orbien_clients_total`（gauge）改名为 `orbien_clients_seen`——gauge 不能带 `_total` 后缀，`promtool check metrics` 会拒绝整个端点（该指标是 #4 切片 2 才引入的，值在 1000 条上限逐出旧 id 时会下降，所以只能是 gauge）。切片 2（运营商侧限流）与切片 3（面板累计流量展示）不在本 PR 内。
- **TCPMUX：多个 TCP 服务共享一个外部端口**（#6，切片 2，本 issue 最后一块）：`protocol = "tcpmux"` 的隧道注册在共享 `remotePort` 上，访问者先发一行前缀 `ORBIEN-TCPMUX <隧道名>\n`（CRLF 也接受），服务端按名字路由，前缀不转发给后端；前缀后的字节原样转发。隧道名全局唯一（跨会话）：已被其他会话注册的名字注册时被拒绝，同一会话重复注册同一名字原子替换旧路由，失败时旧隧道继续工作。端口监听器按需启停：第一个路由注册时启动，最后一个路由离开时停止。前缀错误（格式不对、超长 256 字节、未知名字）或 `limits.tcpMuxPrefixTimeoutSecs`（默认 10 秒，`0` 表示不限）内未发前缀时连接静默关闭、不返回任何字节；各种失败行为相同，不泄露名字是否存在。每个连接先过 #15 的拒绝列表与 PROXY Protocol，再受 `limits.tcpMuxMaxConnsPerIp`（默认 64）/ `limits.tcpMuxMaxConnsPerRoute`（默认 256，`0` 表示不限）并发上限约束。带宽限制、`proxyProtocolVersion`、`maxConnections`、`healthCheck` 与 tcp 相同；服务端 `allowedProtocols` 白名单须包含 `"tcpmux"`。面板上 tcpmux 隧道显示共享端口徽章，注册期间状态为 online。线协议与黄金字节见 `doc/tcpmux-protocol.md`。**行为变更**：无已有行为变化（新协议类型）；注意前缀里只有名字、没有鉴权，知道名字就能连到后端，名字不能当作密钥。#6 至此全部完成。
- **重连历史与内存上限对齐**（#4，切片 2，本 issue 最后一块）：服务端在每次控制连接结束时记一条重连事件：`GET /api/v1/clients/:id/reconnects` 按时间倒序返回（分页 1..200，未知客户端 404），每条含结束时间、原因（`replaced` / `heartbeat_timeout` / `kicked` / `closed_by_client`）、上次连接时长与客户端重连次数（`Login.reconnect_attempt`，同一进程首次登录为 0，每重连一次加 1，仅作参考，不参与登录挑战 HMAC）；客户端列表每条带累计重连总数 `reconnectCount`，> 0 时卡片显示 ↻ 徽章，详情页列出重连历史。历史只在内存里，服务端重启即丢，每客户端保留最近 100 条，全局最多跟踪 1000 个客户端，24 小时无新事件清理。内存上限对齐：`seen_clients` 从 256 改为 1000（与离线记录同上限），按隧道名记的指标表最多 4096 个名字（满了先逐出最早关闭的条目），`/metrics` 不再拉整张客户端快照，只读指标注册表。**行为变更**：`orbien_clients_total` 现在统计累计见过的不同 session id（上限 1000），与它的 HELP 一致；之前它报的是当前在线+离线记录数，那个数仍在 `system/stats` 的 `clientsTotal`。#4 至此全部完成。
- **隧道健康检查与自动熔断**（#4，切片 1）：客户端 `[[tunnels]]` 可配 `healthCheck = { type = "tcp", intervalSecs = 10, timeoutSecs = 3, unhealthyThreshold = 3, healthyThreshold = 2 }`，定期 TCP 连接探测本地 `service` 并把状态变化上报服务端；后端 `unhealthy` 时服务端拒绝新访客连接（HTTP 隧道返回通用 503，TCP/HTTPS 直接关闭连接），已建立连接不受影响；`unknown`（没配、或首次探测未出结果）不拦截。状态机带滞后（连续失败 3 次才变 `unhealthy`，连续成功 2 次才恢复）。`GET /api/v1/tunnels` 每条隧道带 `health` 字段（`healthy` / `unhealthy` / `unknown`），隧道卡片显示健康圆点；客户端断开后它的隧道仍列在列表里，`health` 与 `status` 均为 `offline`。隧道定义不变时重注册保持健康状态，改了 `service` 或 `healthCheck` 后回到 `unknown`。上报只接受本会话注册过的隧道、每会话每分钟最多 60 条。**行为变更**：配了 `healthCheck` 的隧道在后端挂掉后会开始拒绝新连接（之前会一直把访客接到挂掉的后端上）；`healthCheck` 配在 udp 或插件隧道上现在启动即拒绝（之前无此配置项）。重连历史与离线客户端内存上限对齐（`seen_clients` 256 / `/metrics` 解耦）在切片 2。

### Fixed
- **隧道注册不再堵心跳，TCP/UDP 替换失败保住旧隧道**（#10，切片 1）：服务端把每个会话的隧道注册/关闭改走串行队列，注册慢时 Ping 照常响应（之前注册在读循环里同步等待，慢注册会堵住心跳、被看门狗误杀健康会话）；注册与关闭仍按到达顺序应用，`NewTunnelResp` 顺序不变，Pong 可能先于待处理的注册响应返回（客户端按隧道名匹配响应，不受影响）。TCP/UDP 同名替换现在先做完全部校验/策略/限额检查再动旧隧道：新端口与旧端口不同（或协议不同）时新监听先绑定成功、旧隧道才关闭；同协议同端口必须先释放旧监听时，若重新绑定失败，服务端自动按旧定义重新注册（毫秒级监听间隙，已建立连接不受影响），之前失败即丢隧道。HTTP/HTTPS/TCPMUX 本就是原子注册，行为不变。注册路径新增 create-only 模式（同名已存在直接拒绝，检查在注册路径内串行完成），供后续服务端推送隧道（切片 2）的 API 使用，本切片无对外接口变化。**行为变更**：TCP/UDP 替换绑定失败时旧隧道继续工作（之前会被丢掉，客户端 `--watch` 修改失败靠客户端回滚的路径也因此更稳）；其余无变化。协议、客户端 apply 与 REST API 是切片 2，UI 是切片 3，不在本 PR 内。
- **桌面端保存不再丢掉表单不显示的隧道设置**（#16，切片 1）：桌面 UI 保存时按隧道名把表单值合并回已有配置，表单没有的字段原样保留——之前每次保存都会悄悄重置：`maxConnections` 变 0（连接上限取消）、`healthCheck` 被关掉、SOCKS5 的 `authMaxFailures` / `authLockoutSecs` / `idleTimeoutSecs` 变 0（#17 的登录锁定与空闲超时被关掉）、tls-term 的 `requestHeaders` 清空；桌面类型表里没有的隧道（如 `tcpmux`）之前会被改写成 `tcp`，现在原样保留（在 UI 里删除仍然有效，编辑这类隧道请手改配置文件）。桌面新建的 SOCKS5 隧道现在带上与配置文件相同的锁定默认值（5 次 / 600 秒 / 空闲 300 秒），之前是 0（不锁定）。**行为变更**：手写进配置文件的 `maxConnections`、`healthCheck` 等设置现在会在 UI 保存后保留下来（正是验收标准要的）；想清掉它们需要手改文件，UI 保存不再代劳；重命名隧道按新隧道处理，旧设置不跟随新名字。配置文件保护（0600 原子写、平台标准目录、密码遮罩）与证书 pinning 接线是 #16 的切片 2、3，不在本 PR 内。
- **`/metrics` 的 SNI 失败计数行缺少换行**（#9 留下的问题，本切片顺手修复）：`orbien_https_gateway_failures_total` 的 5 个样本之间用的是字面量 `\n` 而不是真正的换行，整段输出拼成一行，`promtool check metrics` 会直接拒绝整个端点。现在每样本一行，CI 新增的 promtool 校验会拦住这类回归。
- 踢出或心跳超时断开的客户端，离线记录的 `tunnel_count` 仍为 0（`shutdown()` 内部排空 `TunnelManager` 后，断线后的记录路径才读取隧道列表，并覆盖了踢出时已捕获好的记录）：现在 `shutdown()` 首次调用时先保存隧道列表，断线记录用保存的列表。
- 断开客户端的离线记录之前 `tunnel_count` 恒为 0（在 `shutdown()` 排空 `TunnelManager` 之后才读取）：现在断线前先捕获隧道列表，`tunnel_count` 正确，且断开客户端的隧道会继续显示在隧道列表里（`offline`）。

### Security
- **P2P 授权洞堵上：未标记的隧道不再接受直连配对**（#7，切片 1）：之前 P2P 只有响应方半成品（没有任何生产代码发起配对，正常用户用不上），但响应方不做任何授权——任何已登录客户端手写一个 `P2pReq`，就能让另一台客户端打洞直连到它任意隧道的本地后端。现在响应方默认拒绝：隧道必须在客户端配置里显式标记 `p2p = { service = true }`，否则客户端在上报候选地址之前就拒绝配对，打洞前还会再查一次（`--watch` 中途去掉标记同样生效）；插件隧道不允许标记（直连会绕过插件直达后端，启动即拒绝）。新增 `p2p-v1` 能力协商：broker 只配对双方都通告了该能力的会话，老客户端（没有 opt-in 检查）永远不会被配对；客户端也忽略未通告 `p2p-v1` 的旧服务端的 P2P 消息。Broker 硬化：拒绝重复 token（之前直接覆盖）、拒绝自己配自己、每发起方 10 次/分钟限速、pending 上限（每会话 4 个、双角色都算，全局 256）、定时驱逐过期配对（之前只在新请求到达时顺带清理）、未知 session 错误不再回显 session id、字段限制（token ≤64 字符固定字符集、候选 ≤16 条且每条必须是可解析的 socket 地址、隧道名走常规规则）、token/隧道名进日志前转义。STUN 硬化：transaction id 改为 CSPRNG 随机（之前由纳秒时钟派生、可预测），非查询目标来源的响应直接丢弃并继续等（之前只记日志仍接受）。服务端新增总闸 `allowP2p`（默认开，启动时读取，`false` 拒绝一切配对）。**行为变更**：P2P 在本切片后实际仍不可用（它从来没可用过）——打通 + visitor 是切片 2，配对密钥与直连加密是切片 3；**在切片 3 落地前不要标记 `p2p.service`**：标记了的隧道接受任何知道 session id 与隧道名的已登录客户端的直连，且不加密。E2E `18-p2p-broker.sh` 用手写客户端覆盖未标记拒绝/重复 token/自配对/畸形 token/未知 peer/老客户端不配对/已标记完成握手。
- **服务端推送隧道是新的攻击面，请按管理员凭据保管 `read-write` key**（#10，切片 2）：推送让 API 调用方决定客户端去连哪个本地地址，泄露的 `read-write` key 可以往所有开启了 `allowServerTunnels` 的客户端的本地网络开入口（元数据服务、数据库等）。防线在客户端：opt-in 默认关、目标 allow-list 默认只有 loopback 且拨号时按解析后地址检查、推送不能用插件也不能占用配置文件里的隧道名；服务端侧 token 策略、域名所有权与运营商限额同样生效，每次推送都记审计事件。只给确实需要的客户端开 opt-in，并把 `serverTunnelAllowList` 收窄到具体地址与端口；`read` key 仍然只能读，调推送接口返回 403。
- **serde_json 升到 1.0.157**：修复 RUSTSEC-2026-0649（从 Map 反序列化 RawValue 跳过 JSON 校验）与 RUSTSEC-2026-0650（解析不可信 Value 可栈溢出），两条公告 2026-12-06 发布，锁文件原为 1.0.151。仅 `Cargo.lock` 一处版本变更，无代码改动；CI 依赖审计随之恢复通过。
- **桌面端证书 pinning 接线与警告**（#16，切片 3，本 issue 最后一块）：桌面配置页的 TLS 区新增证书 Pin 存储（TOFU）路径字段与“跳过证书校验（不安全）”显式开关。之前桌面 UI 两个字段都没有，而客户端自 #12 起默认要求验证服务端证书（TLS 开、无可信 CA、无 Pin 存储、未显式跳过校验就拒绝连接），新装桌面端填好服务器与 token 也连不上，UI 还不说明原因。现在新建的桌面配置默认把 Pin 存储填在配置文件旁的 `tofu-store.txt`，首次连接自动固定服务端证书指纹，之后证书变化即拒绝连接；已有配置的空值不会被擅自改写，但配置页会出现警告条，写明“连接将被拒绝”而不是含糊的“未验证”；TLS 关闭时警告控制连接明文传输（含 token），开启跳过校验时警告中间人风险。证书变更（服务端换证书）后可用 TLS 区的“重置证书 Pin”按钮删除 Pin（带确认步骤），下次连接重新固定。相对路径的 `tofuStoreFile` 现在与证书/私钥/CA 一样按配置文件目录解析（之前按进程启动目录解析，从不同目录启动会 Pin 到不同文件，等于 Pin 失效；命令行客户端同样受益）。**行为变更**：新建桌面配置首次连接会固定服务端证书——服务端若未配固定 `certFile`/`keyFile`，每次重启都是新的自签证书，桌面端会拒绝连接直到重置 Pin，请给服务端配固定证书，或接受换证书时手动重置；已有配置行为不变（空 Pin 存储仍会被拒绝连接，只是现在 UI 会明确警告）。#16 至此全部完成。
- **桌面端配置文件保护**（#16，切片 2）：桌面配置（含登录 token 与隧道密码）保存时改为原子写且仅属主可读——Unix 下临时文件以 0600 创建（残留的宽权限临时文件也会先收紧再写入）、rename 落盘，新建的配置目录 0700；同一套原子写 helper 现在也用于 dashboard passkey store、TOFU pin store 与客户端 session 文件，TOFU store 之前是写完 rename 后才 chmod，临时文件有一段其他用户可读的窗口，现已消除。默认配置位置改为平台标准目录：Windows `%APPDATA%\orbien\orbien.toml`、macOS `~/Library/Application Support/com.orbien.desktop/orbien.toml`、Linux `$XDG_CONFIG_HOME/orbien/orbien.toml`（未设时 `~/.config/orbien/orbien.toml`）；确定不了配置目录时直接报错，永不回落到启动目录——旧版本在 Windows 上 `HOME` 未设置时会把配置写进启动目录下的 `.config\orbien\`，升级后首次启动会自动迁移旧位置的配置（连同 session sidecar 文件），迁移失败则继续用旧位置，不会丢配置。Windows 上不做显式 ACL 操作：`%APPDATA%` 是每用户目录，继承的 ACL 本就只有本用户（及 SYSTEM/管理员）可读。UI 里的 token、basic-auth 密码与 SOCKS5 密码字段改为遮罩显示。桌面端 About 页链接改指本仓库，新增 `SECURITY.md` 说明漏洞报告渠道。**行为变更**：靠另一个账号读同一份桌面配置的部署会断（正是要的）；原子写 rename 会换 inode，靠硬链接/绑定挂载共享配置文件的把戏失效；Windows 与设了 `XDG_CONFIG_HOME` 的 Linux 上默认配置位置变化（自动迁移）；token 不再能在 UI 里肉眼核对。证书 pinning 接线与警告 UX 是 #16 的切片 3，不在本 PR 内。
- **容器镜像加固与产物可验证性**（#19，切片 2）：服务端与客户端镜像改为非 root 系统用户 `orbien` 运行，声明数据卷 `/var/lib/orbien`（示例配置注释了 `dashboard.passkeyStorePath` 指向该卷）；基础镜像（node/rust/debian）按 digest 固定，构建加 `--locked`，由 dependabot 的 docker ecosystem 维护更新；服务端镜像去掉 `EXPOSE 8020`（dashboard 默认关闭，不应声明暴露），新增探测控制端口 9527 的 `HEALTHCHECK`（客户端无固定监听端口，不设健康检查）；删除无引用的旧版 `pack/conf/orbien-server.toml`（旧 schema）。发布产物新增 `SHA256SUMS` 与 SPDX SBOM，并生成 GitHub 构建来源与 SBOM attestation（`id-token: write` / `attestations: write` 只给 release 的 `publish` 与 release-docker 两个 job）；容器镜像用 cosign keyless 签名并带同样的 attestation；`latest` 标签只在推送正式版 tag 时更新，手动触发不再动 `latest`。验证方法见 Docker 文档。**行为变更**：已有部署若把数据写在 root 属主的目录（如旧的 passkey 存储路径），升级后非 root 进程可能写不进去，需改属主或迁到 `/var/lib/orbien` 数据卷；服务端在配置文件旁生成自签名证书，镜像内 `/etc/orbien` 已归 `orbien` 所有（单文件挂载配置可直接写，整目录只读挂载需改配 `certFile`/`keyFile` 或放开写权限）；绑定 80/443 在 Docker 默认 sysctl 下可直接绑，改过 `ip_unprivileged_port_start` 的环境需 `--cap-add=NET_BIND_SERVICE`；基础镜像更新改为 dependabot PR，不再自动跟随可变 tag。
- **Release workflow 加固，release 重新能发**（#19，切片 1）：桌面构建在打包后还跑五步 Tauri 遗留步骤（Apple 签名 secret 导出、同步 Tauri 版本、桌面 `npm ci`、构建不存在的 sidecar 脚本、校验 Tauri 版本），其中三步必然失败（sidecar 脚本不存在、桌面没有 `package-lock.json`、sed 指向不存在的 `desktop/src-tauri/Cargo.toml`），`publish` 依赖桌面 job，所以推 tag 也发不出 release——五步与 Tauri 遗留文件（`desktop/src-tauri/`、`desktop/package.json`、`desktop/src/main.ts`、`desktop/src/styles/`）全部删除，桌面端本就是进程内跑 client，DMG 维持未签名/ad-hoc。权限收紧：`release.yml` 全 workflow 改为只读，只有 `publish` job 有 `contents: write` 并走 `release` environment（required reviewers 需在仓库设置里配，未配则不产生审批门）；`ci.yml`、`docker.yml` 新增只读 `permissions`；四个 workflow 的所有 checkout 都加 `persist-credentials: false`；手动 release（`workflow_dispatch`）只允许从 `main` 触发。所有 action 固定到 commit SHA（之前 checkout/setup-node/setup-python/upload/download-artifact/docker 四件套还是可变版本 tag）；FreeBSD job 不再 `curl | sh` 装 rustup，改下载固定版本的 rustup-init 并校验 SHA-256。新增 dependabot（github-actions / cargo / npm / docker 四个 ecosystem，周更分组）与 CI 依赖审计 job（`cargo audit` + server-ui `npm audit --audit-level=critical`；首次上线若因存量漏洞变红，那正是它的目的）。**行为变更**：还在用 `desktop/package.json` 的 tauri 脚本本地打包的用法将失效（本就是死代码）；从非 `main` 分支手动触发 release 现在直接失败。容器镜像（非 root、digest pin、`--locked`、VOLUME/HEALTHCHECK）与产物可验证性（SHA256SUMS、cosign keyless 签名、attestations）是 #19 的切片 2，不在本 PR 内；#19 要等两切片合并、合并后 test release 跑通、仓库设置（environment 审批、code scanning）配完再手动关闭。
- **HTTPS SNI 网关加固**（#9）：读取 ClientHello 现在有时限（`limits.httpsClientHelloTimeoutSecs`，默认 10 秒，`0` 表示不限时并在 `--check-config` 时警告），之前无限等待；拆到多个 TLS 记录里的 ClientHello 也接受（最多重组 64 KiB，单个记录仍不得超过 16 KiB），之前只认第一个记录；SNI 先归一化再路由（转小写、去尾点，按 DNS 规则校验：单个 label 最多 63 字符、总长最多 253、只允许字母数字与连字符，punycode 可用），多个名字时跳过不合格的、用第一个合格的，之前只转小写、非 UTF-8 的首项会堵死整个查找，注册域名同样校验（过长或非法字符注册时直接拒绝）；未知域名、缺失 SNI、无效 ClientHello 与隧道不可用（客户端已断开、后端不健康、后端连不上）现在行为完全一致（连接直接关闭、不返回任何字节），之前各条路径日志不同、有的还返回错误，原因只记在服务端日志与 `orbien_https_gateway_failures_total{reason}` 计数器（`https_no_match` / `https_no_sni` / `https_invalid_hello` / `https_tunnel_unavailable` / `https_conn_cap`），SNI 不会出现在日志或指标 label 里；新增每来源 64、每路由 256 的并发上限（`limits.httpsGwMaxConnsPerIp` / `limits.httpsGwMaxConnsPerRoute`，`0` 表示不限）。ECH 只看外层 SNI 路由，文档中写明了 ECH 行为与重叠证书的 HTTP/2 连接复用风险。**行为变更**：之前无限等待 ClientHello 的慢速连接现在会在超时后被关闭；之前能注册但永远无法被路由到的非法域名现在注册即拒绝；向后端发 PROXY Protocol 头本来就已支持（客户端 `transport.proxyProtocolVersion`，`tls-term` 除外），本次只补了文档。#9 至此全部完成。
- **HTTP 网关加固**（#6，切片 1）：请求头读取现在有超时（`limits.httpHeadTimeoutSecs`，默认 10 秒，`0` 表示不限时并在 `--check-config` 时警告），之前无限等待；畸形请求头（重复 `Host`、`Content-Length` 与 `Transfer-Encoding` 冲突、头部过多或超大、非法请求行）返回 `400`，之前静默关闭；缺失 `Host` 与未知域名返回完全相同的固定 `404`，之前两者行为可区分；路径匹配前归一化（去查询串、仅解码非保留字符、消除 `.` / `..` 段、合并重复斜杠），按路径段区分大小写匹配，`/app` 不再匹配 `/apple`，大小写变体（如 `/Admin`）返回 `404` 而不再落到更短的开放路由；绝对形式 URI 按 URI 的 authority 选路由（`CONNECT` 仍只用 `Host` 头）；路由 Basic 鉴权改用常时比较，同一来源连续 5 次凭证错误后锁定 600 秒（锁定期间正确凭证也返回 `401`），用户名不再出现在日志里；新增每来源 64、每路由 256 的并发上限（`limits.httpGwMaxConnsPerIp` / `limits.httpGwMaxConnsPerRoute`，`0` 表示不限），超出返回 `503`；每个连接只处理第一个请求后关闭。注册失败不再留下半注册路由（重注册失败时旧隧道继续工作），会话结束时其全部路由被清理。**行为变更**：依赖路径前缀字符串匹配的用法（如 `/app` 匹配 `/apple`、`/Admin` 落到 `/` 开放路由）升级后会返回 `404`；之前无限等待请求头的慢速连接现在会在超时后被关闭；同一个连接上的第二个请求现在会被拒绝（之前也没有复用，只是未明确）。TCPMUX（多 TCP 服务共享一个外部端口的前缀协议）是 #6 的切片 2，不在本 PR 内。
- **客户端配置热更新**（#2，切片 2，`--watch`）：`orbien --watch` 运行时改 `orbien.toml` 里的 `[[tunnels]]` 即时生效，不用重启：新增发 `NewTunnel` 注册，删除发 `CloseTunnel`（新连接立即拒绝，已建立的跑完），修改按同名重新注册；没改的隧道会话不断、不重连。文件每 250 毫秒检查一次，内容稳定 300 毫秒后应用（一次编辑保存只触发一次重载；写临时文件再重命名、截断重写、符号链接替换都能识别）。改动被服务端拒绝时（比如端口已被占用）客户端把旧定义重新注册回去，失败记 `ERROR` 日志（桌面端日志面板可见），等下一次文件改动再试；配置写错时本次重载整体拒绝、正在跑的隧道不变，错误不回显文件内容；每次重载都检查配置文件权限（非 0600 警告）。**行为变更**：配置文件里重名的隧道现在启动即拒绝（之前静默只保留一个）；改同端口的隧道时新旧监听切换之间有短暂空隙；只有 `[[tunnels]]` 能热更新，其他设置仍需重启。服务端推送的隧道（#10）与 HTTP/HTTPS 注册中途失败的半注册路由（#6）仍待后续 issue，#2 至此完成。

### Security
- **denySrcCidrs 与 PROXY Protocol 现在真正生效**（#15）：两者之前只存在于配置与死代码中，从未对任何监听器生效。现在 `denySrcCidrs` 对 TCP/UDP 隧道、控制端口（TCP/KCP/QUIC/WebSocket）和 HTTP/HTTPS 网关的访客都生效，被拒连接在请求数据连接之前关闭；`proxyProtocol` 对 TCP/HTTP/HTTPS 网关生效，控制端口与 UDP 不解析 PP 头，不可信来源发来的 PP 头会被忽略。**行为变更**：已有 `denySrcCidrs` 配置的部署升级后会开始真正拦截；已开启 `proxyProtocol` 的部署，日志 / `X-Forwarded-For` / 客户端看到的访客 IP 将从上游地址变为 PP 头里的真实访客 IP。
- 移除未接入模块树的死代码 `server/src/proxy/`（http/mod/vhost）；其逻辑已由 `server/src/access/mod.rs` 的 `prepare_ingress` 统一实现。
- **UDP 隧道不再向任意地址发包，访客会话有上限**（#14）：服务端只把回复发给最近 30 秒内向隧道发过报文的访客地址，客户端指定的其他目标地址会被丢弃并计数；访客会话始终被跟踪，默认每条隧道最多 1024 个访客（`limits.maxUdpVisitorsPerTunnel`，客户端的 `maxConnections` 只能调低、不能调高）；新增每源 1000 包/秒、每隧道 10000 包/秒的速率限制（`limits.udpPacketsPerSecPerSource` / `limits.udpPacketsPerSecPerTunnel`，`0` 表示关闭）；超过 `udpPacketSize` 的报文会被丢弃并计数（之前是静默截断后转发）；单次 `send_to` 失败只丢弃该报文，不再中断整条隧道的回复；Windows 上收包时的 connection-reset 错误不再结束收包循环；客户端每个 UDP 隧道最多 1024 个访客套接字/任务（`udpMaxSessions`），本地服务支持 IPv6 地址。**行为变更**：依赖“向从未联系过隧道的地址发包”的用法将不再工作；被丢弃报文的字节不再计入流量统计；游戏等访客众多的服务如需更高上限请调高 `maxUdpVisitorsPerTunnel`。
- **SOCKS5 插件加固**（#17）：凭据改用常时比较；同一来源连续登录失败 5 次后锁定 10 分钟（`plugin.authMaxFailures` / `plugin.authLockoutSecs`，`0` 表示不锁定），登录失败按来源记日志（每分钟最多一条）；目标地址默认只放行公网地址，非公网地址（loopback / link-local / 私有地址段 / 未指定地址 / 组播 / 广播 / 文档 / 基准测试 / 保留 / CGNAT 地址段）及客户端自身的服务端地址一律拒绝，域名在客户端解析后按解析出的 IP 再检查一次，白名单 `plugin.allowedTargets`（CIDR 或单个 IP）优先于所有拒绝规则，`plugin.allowPrivateTargets = true` 可放行私有地址段（不放行服务端地址）；每条隧道最多同时转发 64 个连接（`maxConnections` 大于 0 时以它为准），转发连接空闲 300 秒后断开（`plugin.idleTimeoutSecs`，`0` 表示不限制）；短于 16 个字符的密码在启动时警告，未来版本将拒绝。**行为变更**：之前用该代理访问内网的配置，升级后会被拒绝，请按需加白名单或开 opt-in；凭据与代理流量仍是明文传输（SOCKS5 用户名/密码认证本身不加密，且 TLS 包装不是标准协议），请用长随机密码，不要把入口暴露给不可信网络。
- **Dashboard API v1 加固**（#3，切片 1）：`POST /api/v1/config/reload` 不再接受请求体里的 `configPath`，只重读启动时记录的配置文件，错误信息不再回显路径或文件行（TOML 解析错误只保留原因，读文件失败只保留固定前缀）；所有 JSON 错误的 HTTP 状态码现在与信封里的 `code` 一致（之前 kick/delete/reload 出错也返回 200，查不到的客户端/隧道返回无 body 的裸 404），未知 `/api/*` 路径返回 JSON 404 而不再回落到前端 `index.html`；`GET /metrics` 走与 `/api/` 同一套鉴权（会话 Cookie 或 Basic Auth），不再公开；`POST` / `PUT` / `DELETE` 遇到与 `Host` 不符的 `Origin` 或 `Sec-Fetch-Site: cross-site` 时返回 403（不带这些头的 curl/API 调用不受影响）；Basic Auth 失败计入与登录相同的限流器（60 秒 8 次，之后即使凭据正确也返回 429）；可信代理改为配置项 `dashboard.trustedProxies`（IP/CIDR 列表），只有直连对端本身在列表里时才采信 `X-Forwarded-For` / `X-Forwarded-Proto`，IPv6 限流键按 /64 前缀共享；WebAuthn 待处理态 120 秒过期、最多 64 个，`login/begin` 按地址限流；passkey 存储临时文件创建时即为 0600；passkey 注册只允许给当前登录用户或配置的 dashboard 用户；`disableAuth` 配在非 loopback 地址上拒绝启动；非 loopback 地址且无 `https://` origin 时启动警告；`system/health` 的 `uptimeSecs` 改为真实运行时间，`orbien_clients_online` 只计在线客户端。**行为变更**：依赖错误也返回 HTTP 200 的调用方需要按状态码处理；未鉴权的 `/metrics` 抓取会收到 401，请配凭据；`reloadConfig()` 不再发送 `configPath`；被踢的客户端直接退出不重连（见 dashboard 文档）。切片 2（API keys 与 scope）与切片 3（`DELETE /api/v1/tunnels/:name`、审计日志、OpenAPI 契约）不在本 PR 内。
- **Dashboard API keys 与 scope**（#3，切片 2）：配置文件里 `[[dashboard.apiKeys]]`（`name` / `key` / `scope`）可配 API key，用 `Authorization: Bearer <key>` 调用 `/api/v1/*` 与 `/metrics`；`read`（默认）只能 `GET`，调写操作返回 403，`read-write` 可调用全部接口；运行时只存 key 的 SHA-256 哈希（与 #11 客户端 token 同一做法），日志与响应里只出现哈希前 16 位；key 至少 32 个字符（`openssl rand -hex 32` 生成），太短或重名在启动与 reload 预检时直接拒绝；改 key 走 `POST /api/v1/config/reload` 即时生效（坏 key 让整个 reload 失败、旧 key 继续有效）；未知 key 返回 401 并计入按地址的鉴权失败限流，每个 key 的写操作另有 60 次/分钟的限流（429）。**行为变更**：无，`read` key 调写操作新返回 403 是新增的鉴权面，不是已有调用方的回归；会话 Cookie 与 Basic Auth 权限不变。切片 3（`DELETE /api/v1/tunnels/:name`、审计日志、OpenAPI 契约）不在本 PR 内。
- **Dashboard API 补齐删除、审计与 OpenAPI 契约**（#3，切片 3，本 issue 最后一块）：`DELETE /api/v1/tunnels/:name` 与已有的 `DELETE /api/v1/proxies/:name` 完全等价（同一 handler）；`GET /api/v1/tunnels/:name/connections`（proxies 别名同义）列出一条隧道的在线连接（连接 id、访客地址、本端地址、建立时间，分页 1..200，按访客地址过滤 `q`，未知隧道 404），TCP/HTTP/HTTPS 连接进出即注册/注销，UDP 访客进出访客表即注册/注销（30 秒无报文消失），每隧道最多列 1024 条；登录成功/失败、踢客户端、断隧道、配置重载各记一条审计事件（`orbien_audit` target，含操作者、对象、结果与来源 IP，不含任何密码/key/token）；`doc/openapi.yaml` 描述全部 `/api/v1/` 路由与 `{ code, msg, data }` 信封，CI（`scripts/check-openapi.py`）校验路由与契约双向一致、示例通过 schema 校验。**行为变更**：无新增鉴权面；审计事件只进日志流，不落盘、无查询接口；在线连接列表不含实时流量（单条连接的字节数仍只在连接关闭时才知道；隧道级累计流量见 #5 切片 1，约每 1 秒刷新）。#3 至此全部完成。

## [0.2.0] - 2026-08-26

### Added
- 为 `orbien-core` 与 `orbien-client` 补充单元测试（配置解析、限流、消息编解码、代理协议、X-Forwarded-For、run_id、HTTPS2HTTP 请求改写），工作区测试总数从 28 增至 81。
- 新增 Prometheus 指标端点 `GET /metrics`，以标准文本格式暴露客户端数、连接数、总流量与按代理的流量/连接数。
- 安全：dashboard Web 服务新增安全响应头中间件（HSTS、X-Frame-Options、X-Content-Type-Options、Referrer-Policy）。
- 性能：为 `orbien-core` 新增 Criterion 基准测试 `cargo bench -p orbien-core`。
- 文档：dashboard 页新增 Prometheus 监控章节；新增《故障排查》指南。

### Security
- **路径穿越防护**（PR #7）：`load_pem_cert_key()` 现在拒绝 `certFile` / `keyFile` 路径中包含 `..` 的配置，防止通过精心构造的 TLS 配置路径读取任意文件。
- **Proxy 授权 fail-closed**（PR #14）：`authorize_proxy()` 在 `token_policies` 非空时，未列入策略的 token 将被拒绝，不再沿用旧的 fail-open 行为；新增测试覆盖此路径。
- **X-Forwarded-For / X-Forwarded-Proto 取最右值**（PR #18）：`client_key()` 和 `cookie_secure()` 改为取 header 链最右端可信值，防止攻击者通过在左侧注入伪造 IP 绕过限流或降级 Secure cookie。
- **日志注入防护**（PR #19）：新增 `client/src/sanitize.rs`，对来自服务端的不可信字符串（KickOut reason 等）在写入日志前清除 `
`/`
`、ANSI CSI 转义序列及其他控制字符，防止终端日志注入。
- **移除硬编码默认 dashboard 凭据**：服务端启动时强制校验 `dashboard.user` 和 `dashboard.password` 均非空（`dashboard.port > 0` 时），不再有内置默认值。
- **GitHub Actions SHA 固定**（PR #15/#26）：`ci.yml` 和 `release.yml` 中所有第三方 Action 引用替换为不可变 commit SHA，防止供应链攻击。
- **依赖升级**（PR #24）：`rand 0.8 → 0.10.2`，`tokio-tungstenite 0.26 → 0.30.0`，修复上游安全问题；同步适配 `rand 0.10` API（`RngExt` / `rand::rng`）。
- **Java 客户端依赖升级**：jackson-databind、jackson-core、spring-core、netty-handler、tomcat 系列（14 个 CVE）均通过 Aikido 修复至安全版本。

### Changed
- CI `RUST_VERSION` 从 1.88 升至 1.92，与 Slint 1.17.1 MSRV 及 `release.yml` 对齐。
- Cargo 缓存 key 升至 `v2`，强制刷新旧工具链缓存。
- CI Linux job 补充 Slint/winit 所需系统依赖（fontconfig、X11、Wayland dev 库）。

## [0.1.0] - 2026-08-24

首个统一版本。统一了 Cargo / Tauri / package.json / Java pom 的版本号为 `0.1.0`。

### Added
- 内网穿透核心：TCP / UDP / HTTP / HTTPS 代理
- 传输协议：TCP、KCP、WebSocket、QUIC，支持 TCP 多路复用（yamux）
- 安全：Token 隧道鉴权、TLS / mTLS 加密、HTTPS 透明转发与客户端 TLS 终止
- 限流：按代理配置带宽限制（KB / MB），支持 client / server 模式
- 连接限制：按代理配置最大并发连接数 `maxConnections`
- 控制心跳：服务端控制连接心跳与超时检测
- Token 级隧道访问策略：按 token 限制协议与远程端口
- WebAuthn 登录（passkey）+ 会话 Cookie 认证，与 Basic Auth 并存
- Web 管理界面：深色仪表盘、客户端 / 代理监控、踢出代理 API
- 跨平台桌面客户端（Tauri）与 Java 客户端（Spring Boot starter）
- HTTPS2HTTP 插件：在 agent 端终结 TLS 并转发到本地 HTTP

### Changed
- 鉴权摘要算法由 MD5 升级为 HMAC-SHA256（`privilege_key`）
- 消息读取增加超时，防止任务饥饿
- 提升 `JOIN_BUF` 至 512KB，调整 yamux 接收窗口

### Security
- 升级 yamux 0.13 → 0.14.0（GHSA-4w32-2493-32g7），固定 rustls 0.23.41
- 忽略 PROXY 协议，除非配置了受信 CIDR
- 拒绝过期的鉴权时间戳，收紧代理注册

### Fixed
- 修复 PROXY v1/v2 解析与构建的边界情况
- 修复 QUIC 客户端连接端口（应连 quicBindPort 而非 bindPort）
- 修复会话 / 代理替换时的资源泄漏
- 修复 dashboard 401 时重定向到登录页

## [0.0.4] - 2026-08-23

### Added
- 服务端 Web 管理界面初步版本
- 发布脚本与 musl 兼容包

## [0.0.3] - 2026-08-23

### Added
- Orbien v2 核心代码提交
- README 与文档

[Unreleased]: https://github.com/zzzhoo1/orbien/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/zzzhoo1/orbien/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zzzhoo1/orbien/compare/v0.0.4...v0.1.0
[0.0.4]: https://github.com/zzzhoo1/orbien/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/zzzhoo1/orbien/releases/tag/v0.0.3
