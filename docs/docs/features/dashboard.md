---
sidebar_position: 2
sidebar_label: 管理界面
title: 管理界面
---

# 管理界面

服务端 Web 管理面板。 `port > 0` 时启用，启用后 **必须** 配置 `user` 与
`password`。

![dashboard.png](/img/dashboard.png)

## 示例

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"

[dashboard]
addr = "0.0.0.0"
port = 8020
user = "admin"
password = "123456"
```

浏览器访问 `http://SERVER_IP:8020`，在弹出框输入用户名和密码登录。

:::tip
`addr` 默认为 `127.0.0.1`（仅本机），需远程访问时设为 `0.0.0.0`
:::

## 参数

| 参数                    | 必填 | 默认值         | 说明                   |
|-----------------------|----|-------------|----------------------|
| `webServer.addr`      | 否  | `127.0.0.1` | 监听地址；远程访问需 `0.0.0.0` |
| `webServer.port`      | 是  | `0`         | 监听端口；`0` 表示关闭        |
| `webServer.user`      | 是* |             | Basic Auth 用户名       |
| `webServer.password`  | 是* |             | Basic Auth 密码        |
| `webServer.assetsDir` | 否  |             | 静态资源目录；空则使用内置前端      |

\* 当 `port > 0` 时，`user` 和 `password` 为必填项，以防止未授权访问。

## 命令行

无配置文件时也可用参数开启：

```shell
./orbien-server --dashboard_port 8020 --dashboard_user admin --dashboard_pwd 123456
```

| 参数                 | 默认值       | 说明          |
|--------------------|-----------|-------------|
| `--dashboard_addr` | `0.0.0.0` | 监听地址        |
| `--dashboard_port` | `0`       | 监听端口；`0` 关闭 |
| `--dashboard_user` | (空)      | 用户名（必填）     |
| `--dashboard_pwd`  | (空)      | 密码（必填）      |

**安全提示**：当启用 dashboard（`--dashboard_port > 0`）时，必须显式提供 `--dashboard_user` 和 `--dashboard_pwd`，否则服务器将拒绝启动。请勿使用弱密码或默认凭据（如 admin/admin）。

## Token 策略

Monitor 页会展示每个 token 的活跃控制连接数，以及 `allowed_tunnels`、`allowed_protocols`、`allowed_remote_ports`。配置了策略但当前没有连接的 token 也会列出。

## API 响应约定

所有 `/api/v1/` 接口返回统一信封 `{ code, msg, data }`，列表为
`{ total, page, pageSize, items }`（`page` 从 1 开始，`pageSize` 钳制在
1~200，默认 50）。**HTTP 状态码与信封里的 `code` 一致**：出错时不再
返回 HTTP 200 嵌一个错误 `code`，而是直接返回对应的状态码（404、422
等），`msg` 里是错误原因。未知 `/api/*` 路径返回 JSON 404，永远不会
回落到前端 `index.html`。

## 踢出客户端

`DELETE /api/v1/clients/:id`（或 `POST /api/v1/clients/:id/kick`）断开
客户端的控制连接，`DELETE /api/v1/proxies/:name` 断开一条隧道。
`DELETE /api/v1/tunnels/:name` 是同一操作的规范路径，与 proxies
路径完全等价（同一 handler）：

- 被踢的客户端**直接退出，不会自动重连**，需要手动重新启动；正常断线
  （非踢出）才会按退避策略重连。
- 重复删除同一个客户端或隧道返回 404（`client not online` /
  `proxy not found`）。
- 踢出与客户端断线竞态时，若客户端已不在先，同样返回 404。

隧道详情页的在线连接列表来自
`GET /api/v1/tunnels/:name/connections`（`GET /api/v1/proxies/:name/connections`
等价）：返回当前在线的访客连接，每条含连接 id、访客地址
`remoteAddr`、本端地址 `localAddr` 与建立时间 `connectedAt`；
支持 `page` / `pageSize`（1..200）与按访客地址过滤的 `q`。
在线字节数不显示——流量只在连接关闭时才知道。UDP 隧道的访客在
30 秒无报文后从列表消失（与 #14 的访客会话超时一致）。

## 隧道健康检查

客户端给一条隧道配 `healthCheck` 后，会定期用 TCP 连接探测本地
`service`，把状态变化（`healthy` / `unhealthy`）上报给服务端：

```toml
[[tunnels]]
name = "web"
protocol = "http"
service = "127.0.0.1:3000"
domains = ["app.example.com"]
healthCheck = { type = "tcp", intervalSecs = 10, timeoutSecs = 3, unhealthyThreshold = 3, healthyThreshold = 2 }
```

- 只有 `type = "tcp"` 一种探测；`healthCheck` 配在 udp 或插件隧道上
  会在启动时直接拒绝（配置加载失败）。
- 状态机带滞后：连续失败 `unhealthyThreshold` 次才变 `unhealthy`，
  `unhealthy` 后要连续成功 `healthyThreshold` 次才恢复 `healthy`；
  首次探测成功即为 `healthy`，超时按失败算。`intervalSecs` 最小 1
  秒，`timeoutSecs` 必须小于 `intervalSecs`。
- 后端 `unhealthy` 时服务端拒绝新访客连接：HTTP 隧道返回 503
  （通用正文，不透露原因），TCP/HTTPS 隧道直接关闭连接；已建立的
  连接不受影响。没上报过（`unknown`：没配 `healthCheck`、或首
  次探测还没出结果）不拦截。
- `GET /api/v1/tunnels` 与 `GET /api/v1/tunnels/:name` 的每条隧道
  带 `health` 字段：`healthy` / `unhealthy` / `unknown`；客户端
  断开后它的隧道仍列在列表里，`health` 与 `status` 均为 `offline`。
  隧道卡片上用健康圆点表示（绿/红/灰），`offline` 单独一种样式。
- 隧道定义不变时重注册（`--watch` 改了别的隧道、或服务端重载后
  客户端重连）保持已有健康状态；改了 `service` 或 `healthCheck`
  后状态回到 `unknown`，等下一次探测。
- 健康上报只接受本会话注册过的隧道、且每会话每分钟最多 60 条；
  超出或上报未注册的隧道会被忽略（只记日志，不踢出客户端）。

## 重连历史

服务端在每次控制连接结束时记一条重连事件（#4，切片 2）：

- `GET /api/v1/clients/:id/reconnects` 按时间倒序返回，支持
  `page` / `pageSize`（1..200）；未知客户端返回 404，有记录但
  无重连的客户端返回空页。每条含结束时间 `at`（RFC 3339 UTC）、
  原因 `reason`、上次连接时长 `prevDurationSecs` 与客户端的
  重连次数 `attempt`。
- 原因只有服务端能观测到的四种：`replaced`（同一 session id
  被新登录替换）、`heartbeat_timeout`（服务端心跳看门狗超时）、
  `kicked`（Dashboard 踢出，或收到过多未预期消息后服务端主动
  断开）、`closed_by_client`（连接关闭/EOF，如客户端被杀、网络
  断开或正常退出）。服务端重启、鉴权失败没有会话可言，不产生
  事件。
- `attempt` 是客户端自己数的：同一进程首次登录为 0，每重连一
  次加 1，随 `Login` 上报；它只是参考信息，不参与 #12 的登录
  挑战 HMAC。
- 客户端列表的每条带 `reconnectCount`（该客户端累计重连总数，
  不设上限；> 0 时卡片上显示 ↻ 徽章），详情页有重连历史列表。
- 历史只在内存里，服务端重启即丢：每客户端保留最近 100 条，
  全局最多跟踪 1000 个客户端，24 小时无新事件的客户端会被清理
  （与离线记录的上限/TTL 对齐）。
- 内存上限顺带对齐了两处：`seen_clients` 从 256 改为 1000，与
  离线记录同上限；按隧道名记的指标表最多 4096 个名字，满了先逐
  出最早关闭的条目（全是运行中时逐最先开始的）。`/metrics` 不
  再拉整张客户端快照，只读指标注册表，所以抓取耗时不再随离线
  记录数增长；`orbien_clients_seen` 现在就是累计见过的不同
  session id（上限 1000），与它的 HELP 一致——之前它报的是当前
  在线+离线记录数，那个数仍在 `system/stats` 的 `clientsTotal`。

## 安全说明

- `disableAuth = true` 只允许在 loopback 地址上启动；配在非 loopback
  地址上服务器会拒绝启动。
- Dashboard 绑在非 loopback 地址、且没有 `https://` origin 时，启动会
  打出警告：Basic Auth 头与登录密码在明文 HTTP 上是裸奔的，请开启
  下面的 `[dashboard.tls]` 或在前面放一个 TLS 反向代理。占位密码
  （如 `CHANGE_ME`）启动时直接拒绝。

### Dashboard TLS（HTTPS）

dashboard 可以自己终止 TLS，不必依赖反向代理（借鉴上游
orbien-org/orbien 的管理面板 HTTPS，按本 fork 的 fail-closed
约定适配）：

```toml
[dashboard]
addr = "0.0.0.0"
port = 8020
user = "admin"
password = "..."   # 真实强密码
externalUrl = "https://orbien.example.com"

[dashboard.tls]
certFile = "./certs/dashboard.crt"   # PEM 证书链，叶证书在前
keyFile = "./certs/dashboard.key"    # PEM 私钥，保持 0600
```

- 两个文件都配才启用；只配一个启动直接拒绝。证书/私钥缺失、
  解析失败或不匹配同样拒绝启动——**不会**静默降级为明文 HTTP。
- 启用后 dashboard 端口只讲 HTTPS，明文 HTTP 请求会被直接断开。
- 会话 cookie 自动带 `Secure`（不依赖 `externalUrl` 推导）；
  `externalUrl` 仍应写浏览器实际访问的 `https://` 地址（OIDC
  回调、WebAuthn origin 都从它推导），写成 `http://` 时
  `--check-config` 会警告。
- 私钥文件 group/other 可读时启动打警告。
- 证书轮换需重启服务端（reload 报告把 `dashboard` 段归入
  requiresRestart）。相对路径按配置文件所在目录解析。
- 仍可用反向代理终止 TLS（不配 `[dashboard.tls]`，配
  `trustedProxies` + `https://` 的 `externalUrl`）；两者不要叠加
  成代理明文回源。
- `GET /metrics` 与 `/api/` 走同一套鉴权（会话 Cookie、Basic Auth 或
  API key），不再公开；抓取时必须提供凭据。
- 登录、Basic Auth 与未知 API key 的失败共享同一个限流器：同一来源
  60 秒内失败 8 次后会被限流（429），窗口过去之前即使凭据正确也会被
  拒绝；IPv6 按 /64 前缀共享桶。
- API key 写操作还有每 key 限流：同一 key 60 秒内最多 60 次写请求，
  超过返回 429。
- 浏览器跨站请求会被拦截：`POST` / `PUT` / `DELETE` 带有与 `Host`
  不符的 `Origin`、或 `Sec-Fetch-Site: cross-site` 时返回 403；不带
  这些头的调用（如 curl）不受影响。
- 反向代理部署：`trustedProxies` 列出可信代理的 IP 或 CIDR，只有直连
  对端本身在列表里时才采信 `X-Forwarded-For` / `X-Forwarded-Proto`
  （用于限流键与 Cookie 的 `Secure` 标记）；不配时转发头一律忽略。
- WebAuthn 待处理态 120 秒过期、最多 64 个，`login/begin` 按地址限流；
  注册 passkey 只允许给当前登录用户（会话）或配置的 dashboard 用户
  （Basic Auth）注册。

## OIDC / SSO 登录

Dashboard 可以接 OpenID Connect 提供商（Google、Keycloak、Authentik、
Entra ID 等）做单点登录（#8）：Authorization Code + PKCE，服务端校验
ID token 的签名 / `iss` / `aud` / `exp` / `nonce` 后按 claim 映射角色
（`admin` 可写，`viewer` 只读；viewer 登录后写操作按钮在 UI 里隐藏，
服务端对写请求仍直接 403）。启用后登录页会出现「使用 SSO 登录」
按钮（入口 `GET /api/v1/auth/oidc/start`）；登录失败会跳回登录页并
带一个粗粒度错误码（`?error=oidc_denied` / `oidc_state` /
`oidc_unreachable` / `oidc_not_allowed` / `oidc_failed`），URL 里不含
提供商原文或 claim 内容，精确原因看审计日志。设置页有只读的认证
配置摘要（methods、issuer、域名、组映射、当前角色；不含 secret，
`allowedSubjects` 只显示个数）。完整配置：

```toml
[dashboard]
externalUrl = "https://orbien.example.com"   # 回调地址由此推导

[dashboard.auth]
# 启用方式列表；去掉 "password" 即禁用密码登录与 Basic Auth。
# 不写 = ["password", "webauthn"]（历史行为）。只配下面的 oidc 表
# 而不把 "oidc" 放进 methods，SSO 不会启用。
methods = ["oidc", "webauthn"]

[dashboard.auth.oidc]
issuer = "https://accounts.google.com"
clientId = "xxxx.apps.googleusercontent.com"
clientSecret = "{{env.OIDC_CLIENT_SECRET}}"  # 支持 env 占位符，永不进日志
# redirectUrl 不写时 = externalUrl + /api/v1/auth/oidc/callback；
# 在提供商处注册的回调地址必须与之一字不差。
allowedDomains = ["example.com"]      # 邮箱域名精确匹配（不含子域名）
# requireEmailVerified = true        # 默认；设 false 必须同时配 allowedSubjects
groupClaim = "groups"                 # ID token 里组名所在的 claim
roleMap = { admins = "admin", viewers = "viewer" }
# defaultRole 不写 = fail-closed：没映射到组的用户直接拒绝；
# 显式写 defaultRole = "viewer" 才放行未映射用户。
# allowedSubjects 非空时是 subject 白名单：不在名单里的一律拒绝；
# 条目可带角色，如 { sub = "12345", role = "admin" }，不带角色的
# 条目按组映射定角色、没有映射时为 viewer。
# allowedSubjects = ["12345"]
sessionTtl = "4h"                     # OIDC 会话时长（"30m"/"3600s"/秒数）
# endSessionOnLogout = false          # 登出时是否也跳提供商 end-session
# scopes = ["groups"]                 # 额外 scope（openid profile email 之外）
```

要点：

- **锁死警告**：`methods` 去掉 `"password"` 后，IdP 故障就等于没人能
  登录。紧急通道是服务端环境变量 `ORBIEN_BREAK_GLASS=1`（临时恢复
  密码路径，每次使用记审计日志，用完关掉）；`dashboard.user/password`
  因此仍是必填。改 auth 配置需重启（reload 报告归入
  `requiresRestart`）。
- **新的出站 HTTP 面**：开启 OIDC 后服务端会主动请求 issuer 的
  discovery / JWKS / token 端点。默认只允许 HTTPS + 公网地址，
  discovery 文档里给出的端点同样逐个检查，不跟随重定向，10 秒超时、
  响应上限 1 MiB，主机名解析到私有地址（DNS rebinding）也会在连接
  时拒绝；不读环境代理变量，IdP 必须能从服务端直连。自建 IdP 在
  局域网时显式设 `allowPrivateIssuer = true`，这同时是唯一允许明文
  HTTP issuer 的开关——只在可信局域网用。
- 角色映射 fail-closed：`allowedDomains` 要求邮箱域名精确相等
  （`sub.example.com` 不算 `example.com`），`hd` claim 存在时也必须
  在名单内；`email_verified` 默认必须为真。会话身份是
  `oidc:<issuer>:<sub>`，可用
  `DELETE /api/v1/auth/sessions/{identity}` 吊销；登录成功/拒绝都记
  审计日志（拒绝带原因分类，不含 token/secret）。
- JWKS 轮换自动处理：遇到未知 `kid` 会重新拉取 discovery+JWKS
  （有限流）再验一次。
- **停用账号的语义**：在 IdP 停用/删除用户只阻止新登录；已签发的
  dashboard 会话活到 `sessionTtl` 到期为止（默认 4 小时）。需要立即
  踢下线时用 admin 会话调
  `DELETE /api/v1/auth/sessions/oidc:<issuer>:<sub>` 吊销该身份的
  全部会话。
- `requireEmailVerified = false` 只在同时配了 `allowedSubjects`
  白名单时才被接受（启动校验）：邮箱未验证时域名检查没有意义，
  准入只能靠 subject 白名单。
- 依赖说明：传递依赖 `rsa` 带 RUSTSEC-2023-0071（私钥 PKCS#1 v1.5
  解密的时序侧信道）；这里只用 IdP 公钥验签、无 RSA 私钥与解密
  操作，漏洞路径不可达，`.cargo/audit.toml` 中带理由忽略。

### Google Workspace 示例

在 Google Cloud Console 建 OAuth 2.0 Web 客户端：授权重定向 URI 填
`https://orbien.example.com/api/v1/auth/oidc/callback`（即
`externalUrl` + `/api/v1/auth/oidc/callback`，必须一字不差）。然后：

```toml
[dashboard.auth]
methods = ["oidc", "webauthn"]

[dashboard.auth.oidc]
issuer = "https://accounts.google.com"
clientId = "xxxx.apps.googleusercontent.com"
clientSecret = "{{env.OIDC_CLIENT_SECRET}}"
allowedDomains = ["example.com"]   # 你的 Workspace 域名；hd 也会被查
# Google 的 ID token 没有 groups claim：组映射用不上，靠
# allowedSubjects 白名单或 defaultRole 定角色。例如只放行名单内
# 的人、其中一人是 admin：
allowedSubjects = [
  { sub = "110169484474386276334", role = "admin" },
  "117234567890123456789",
]
```

`sub` 是 Google 账号的稳定唯一 ID（不是邮箱），可在首次登录被拒的
审计日志身份 `oidc:https://accounts.google.com:<sub>` 里看到，或用
Google 的 tokeninfo 端点查。不想维护名单时可改用
`defaultRole = "viewer"` + `allowedDomains`：域名内所有人可只读
登录，admin 仍走本地密码/passkey（把 `"password"` 留在 methods 里）
或名单条目。注意 `defaultRole = "admin"` 等于域名内人人可写，
`--check-config` 会对此警告。

### Authentik 示例

在 Authentik 建 OAuth2/OpenID Provider + Application：Redirect URI
填 `https://orbien.example.com/api/v1/auth/oidc/callback`，并给
provider 绑定一个把用户组写进 `groups` claim 的 scope mapping
（Authentik 内置的 `authentik default OAuth Mapping: OpenID 'profile'`
不含组，需要自定义 property mapping 返回 `{"groups": [...]}`，或
直接用现成的 groups mapping 并在 `scopes` 里请求它）。然后：

```toml
[dashboard.auth]
methods = ["oidc"]

[dashboard.auth.oidc]
issuer = "https://auth.example.com/application/o/orbien/"
clientId = "orbien"
clientSecret = "{{env.OIDC_CLIENT_SECRET}}"
groupClaim = "groups"
roleMap = { "orbien-admins" = "admin", "orbien-viewers" = "viewer" }
# defaultRole 不写：不在这两个组里的人一律拒绝（fail-closed）。
# Authentik 在局域网/内网时才需要下面这行（同时放行明文 HTTP）：
# allowPrivateIssuer = true
```

issuer 末尾的 `/` 以 Authentik 的 discovery 文档为准（`iss` 必须与
配置逐字一致）；Keycloak 同理，issuer 形如
`https://kc.example.com/realms/<realm>`，组 claim 需在 client scope
里加 Group Membership mapper 并把 `groupClaim` 设为 mapper 的
claim 名（默认 `groups`，值可能带 `/` 前缀，`roleMap` 的键要与之
一致）。

## API Keys

给程序化调用准备的鉴权方式（#3，切片 2）：在配置文件里配
`[[dashboard.apiKeys]]`，调用时带 `Authorization: Bearer <key>`：

```toml
[dashboard]
port = 8020
user = "admin"
password = "CHANGE_ME"

# 每个 key：name 唯一，key 至少 32 个字符，scope 是 read（默认，只读）
# 或 read-write（可写）。
[[dashboard.apiKeys]]
name = "monitoring"
key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
scope = "read"
```

生成 key：

```shell
openssl rand -hex 32
```

```shell
curl -H "Authorization: Bearer <key>" http://127.0.0.1:8020/api/v1/system/info
curl -H "Authorization: Bearer <key>" http://127.0.0.1:8020/metrics
```

- `read` key 只能调用 `GET`（和 `HEAD`）接口，包括 `/metrics`；调
  `POST` / `PUT` / `DELETE`（reload、kick、删除）返回 403。
  `read-write` key 可以调用全部接口。
- 服务端运行时只存 key 的 SHA-256 哈希，不存明文；日志与响应里只出现
  哈希的前 16 位（key id），不会出现 key 本身。配置文件里是明文，
  请把配置文件设为 0600、不要提交到仓库。
- 改 key 只需改配置文件后调 `POST /api/v1/config/reload`（需要
  `read-write` key 或会话登录）：新增的 key 立即生效，被删的 key 立
  即失效；配置里有不合格的 key（太短、重名）时整个 reload 失败，
  旧 key 继续有效。
- 未知的 key 返回 401，并计入按地址的鉴权失败限流；每个 key 的写操作
  另有 60 次/分钟的限流，超过返回 429。
- API key 只走配置文件管理：没有新建/吊销接口，也没有对应的 UI 页面。

## 服务端推送隧道

自动化（CI/CD、Ansible、homelab 工具）可以不改客户端的 `orbien.toml`，
直接通过 API 让一个**已连接**的客户端注册、替换或移除隧道（#10）。
需要 `read-write` API key 或 dashboard 会话登录；`read` key 返回 403。

也可以不用调 API：dashboard 打开某个客户端的详情页，底部有「推送隧道」
表单（名称、协议 tcp/udp/http/https/tcpmux、本地目标、远程端口或域名、
BasicAuth），选新建或替换后提交即可；密码字段遮罩显示、只写不读，提交后
立即从表单清除。失败时表单按状态码说明原因：501 旧版客户端不支持、403
客户端拒绝（未开 opt-in / 目标不在 allow-list / 名称属于配置文件）、409
同名已存在、404 客户端离线、504 等待超时（隧道仍可能迟到注册，刷新列表
确认）。推送成功的隧道在隧道列表与客户端详情里带「服务端推送」标记。

```shell
# 在会话 sess-1 上新建一条 TCP 隧道：公网 18080 -> 客户端本机 8080
curl -X POST -H "Authorization: Bearer <key>" -H 'Content-Type: application/json' \
  -d '{"name":"web","protocol":"tcp","remotePort":18080,"localIp":"127.0.0.1","localPort":8080}' \
  http://127.0.0.1:8020/api/v1/clients/sess-1/tunnels

# 替换（不存在则新建）；失败时旧隧道继续工作
curl -X PUT -H "Authorization: Bearer <key>" -H 'Content-Type: application/json' \
  -d '{"protocol":"tcp","remotePort":18081,"localIp":"127.0.0.1","localPort":8081}' \
  http://127.0.0.1:8020/api/v1/clients/sess-1/tunnels/web

# 移除：删除推送隧道时客户端那边的条目一并删掉
curl -X DELETE -H "Authorization: Bearer <key>" \
  http://127.0.0.1:8020/api/v1/tunnels/web
```

请求体字段与客户端自己注册隧道时相同（`name`、`protocol`、
`remotePort`、`localIp`、`localPort`、`domains`、`locations`、
`basicAuthUser` / `basicAuthPassword`、`hostHeaderRewrite`、`headers`、
`responseHeaders`、`routeByHttpUser`、`bandwidth`、
`bandwidthLimitSide`、`maxConnections`、`healthCheck`），完整契约见
`doc/openapi.yaml`。没有插件字段：推送的隧道永远不能选择或配置插件
（socks5 / tls-term），请求体里出现未知字段（比如 `plugin`）直接 400。
`basicAuthPassword` 只写不读：随推送下发给客户端，任何 GET、日志与
审计事件里都不会出现。响应 `data` 含 `name`、`sessionId`、
`remoteAddr`（可达地址）与 `origin: "pushed"`；隧道列表里每条隧道也
带 `origin`（`config` 或 `pushed`）。

客户端侧是三道防线，缺一不可，服务端不是唯一的检查：

- **opt-in，默认关**：客户端配置里写 `allowServerTunnels = true` 才
  接受推送；没开的客户端明确拒绝，API 返回 403 并说明原因。改这个
  开关需要重启客户端（或重连），`--watch` 只热更新 `[[tunnels]]`。
- **目标 allow-list**：`serverTunnelAllowList` 限定推送隧道能指向的
  本地目标，每项是 IP 或 CIDR，可带端口或端口范围，如
  `["127.0.0.1:3000-3999", "192.168.1.0/24:8080"]`；不写时默认只有
  loopback（`127.0.0.1`、`::1`，任意端口）。检查在访客连接拨号时按
  **解析后的地址**做，主机名在推送后改解析到名单外也会被拒绝。
- **不能碰配置文件里的隧道**：推送的名字与 `orbien.toml` 里的隧道
  同名会被客户端拒绝（403）；反过来 `--watch` 把同名隧道写进配置
  文件时，配置赢、覆盖推送的那条。

其余语义：

- 推送的隧道**随会话结束**：客户端断线、重连、重启后消失，不写回
  配置文件，自动化需要自己重新推送；服务端不会排队等离线客户端
  上线，未知或离线会话返回 404。
- token 策略、域名所有权与运营商限额对推送隧道同样生效（注册走与
  客户端自发注册完全相同的路径）；被策略拒绝时 API 返回 422 与
  服务端的错误信息。
- `POST` 同名已存在（配置或推送）返回 409；同一会话同一名字同时
  只能有一个推送在途，第二个立即 409。调用最多等 10 秒，超时
  返回 504（隧道仍可能迟到注册成功）。
- 老客户端（不支持推送协议）返回 501，服务端不会把推送消息发给
  它。桌面客户端默认不接受推送，需在配置页开启，见桌面端文档。
- 每次创建、替换、移除都记审计事件（`tunnel.push.create` /
  `tunnel.push.replace` / `tunnel.disconnect`），含操作者、目标会话
  与隧道名。

> **安全提醒**：能推送隧道的凭据等于能往所有 opt-in 客户端的本地
> 网络开入口。`read-write` API key 请按管理员凭据保管；只给确实
> 需要的客户端开 `allowServerTunnels`，并尽量把
> `serverTunnelAllowList` 收窄到具体地址与端口。

## 配置重载

改完配置文件后调 `POST /api/v1/config/reload`（需要 `read-write` key
或会话登录），服务端重读启动时记录的配置文件（请求体会被忽略，
`configPath` 写了也没用）。整个文件先解析校验，任何错误都会让本次
reload 整体失败、正在运行的配置保持不变；错误信息不回显路径或文件
行。

响应里的 `data` 有三个列表：

- `applied`：无需重启即已生效的改动——token 策略（新注册立即按新
  策略鉴权，已在跑的隧道不受影响）、`denySrcCidrs` / PROXY Protocol
  设置、API key。
- `requiresRestart`：需要重启进程才生效的改动——`listen`、端口、
  `rootDomain`、网关设置、共享登录 token，以及其他所有改动（`limits`、
  `transport`、`dashboard` 等）。
- `changed`：上面两者的并集，保留作兼容（deprecated）。

注意：共享登录 token 的改动只报告在 `requiresRestart` 里——登录时
读的是启动时的配置，改了 token 不重启，新登录仍用旧 token。两次连
续 reload 的差异按上一次成功应用的配置算，不会重复报告更早的改动。
每次 reload（成功或失败）都会记一条 `config.reload` 审计事件，带上
改动的键名（只有键名，没有值）。

配置文件里有密钥（登录 token、token 策略、dashboard 密码），服务端
与客户端都在启动与每次 reload 时检查权限：文件组/其他用户可读时
（非 0600）会在启动日志里警告。请把配置文件设为 0600、不要提交到
仓库。

## 审计日志

登录、踢出、断开隧道与配置重载会写结构化审计事件（#3，切片 3），
只写日志、不落盘也不提供查询接口：

```text
INFO orbien_audit: audit login.failure actor=admin target=admin outcome=failure audit_event="login.failure" actor_kind="password" actor=admin audit_target="admin" outcome="failure" peer="203.0.113.7"
```

- 事件：`login.success` / `login.failure`（密码与 WebAuthn 登录）、
  `client.kick`（踢出客户端，含 `DELETE /clients/:id`）、
  `tunnel.disconnect`（`DELETE /tunnels/:name` 与
  `DELETE /proxies/:name`，detail 含所属会话与隧道来源
  `config` / `pushed`）、`tunnel.push.create` /
  `tunnel.push.replace`（服务端推送隧道，成功与失败都记，detail 是
  目标会话）、`config.reload`（成功与失败）。
  自然断线（客户端掉线、隧道关闭）没有操作者，不记审计。
- 每个事件含操作者 `actor`（会话/Basic 用户名或 16 位 API key id，
  未鉴权时为 `anonymous`）、操作对象 `audit_target` 与来源 IP
  `peer`；绝不含密码、API key 或 token。
- 只看审计事件：`RUST_LOG=orbien_audit=info`。

## OpenAPI 契约

Dashboard API 的契约是仓库根目录的 `doc/openapi.yaml`：覆盖
`/api/v1/` 全部路由（加 `/healthz` 与 `/metrics`），描述
`{ code, msg, data }` 信封与分页形状，主要响应附示例。
CI（`scripts/check-openapi.py`）在每次提交时校验：路由与契约
双向一致、每个 200 响应有 schema、示例通过 schema 校验；
改路由不改契约会让 CI 变红。契约是手写文档而非生成代码——
新增路由时请同步更新 `doc/openapi.yaml`。

## Prometheus 监控

服务端内置 Prometheus 指标端点 `GET /metrics`，以标准文本格式暴露监控指标，可直接被 Prometheus / Grafana 抓取。**该端点需要鉴权**（会话 Cookie 或 Basic Auth），不再公开。

```shell
curl -u admin:123456 http://SERVER_IP:8020/metrics
```

返回示例：

```text
# HELP orbien_clients_online Current number of online clients.
# TYPE orbien_clients_online gauge
orbien_clients_online 3
# HELP orbien_traffic_in_bytes_total Total bytes received.
# TYPE orbien_traffic_in_bytes_total counter
orbien_traffic_in_bytes_total 12345678
# HELP orbien_proxy_connections_current Current connections per proxy.
# TYPE orbien_proxy_connections_current gauge
orbien_proxy_connections_current{proxy="web",type="http"} 5
```

### 指标列表

| 指标 | 类型 | 说明 |
|------|------|------|
| `orbien_clients_online` | gauge | 当前在线客户端数 |
| `orbien_clients_seen` | gauge | 累计见过的客户端数（不同 session id，上限 1000；不是当前在线+离线记录数，后者是 `system/stats` 的 `clientsTotal`） |
| `orbien_connections_current` | gauge | 当前活跃连接数 |
| `orbien_connections_total` | counter | 自启动以来累计接受的连接数（失败的 accept 不计入） |
| `orbien_traffic_in_bytes_total` | counter | 自启动以来累计接收字节数 |
| `orbien_traffic_out_bytes_total` | counter | 自启动以来累计发送字节数 |
| `orbien_proxy_connections_current{proxy,type}` | gauge | 按代理的当前连接数 |
| `orbien_proxy_connections_total{proxy}` | counter | 按代理自启动以来累计接受的连接数 |
| `orbien_proxy_traffic_in_bytes_total{proxy}` | counter | 按代理自启动以来累计接收字节数 |
| `orbien_proxy_traffic_out_bytes_total{proxy}` | counter | 按代理自启动以来累计发送字节数 |

`_total` 计数器是**累计值**：从服务端启动开始单调递增，隧道重新注册（即使换协议）也不会清零；服务端重启后从 0 重新开始（不落盘持久化，这是 Prometheus 计数器的常规语义，`rate()` / `increase()` 不受影响）。长连接的字节数约每 1 秒刷新一次，不必等连接关闭；连接异常结束时已传输的字节数也会被计入。已关闭隧道的条目保留 24 小时，之后从 `/metrics` 与 API 中消失（上限 4096 条）。当日流量仍可通过 API 的 `todayTrafficIn` / `todayTrafficOut`（及 `trafficHistoryDays7`）查看。面板的隙道详情页显示自启动以来的累计流量与累计连接数，并按 2 秒轮询算出实时速率（计数器下降时，例如服务端重启后，速率为 0）；监控页的流量面板同样显示累计值。

### Prometheus 抓取配置

```yaml
scrape_configs:
  - job_name: "orbien"
    static_configs:
      - targets: ["SERVER_IP:8020"]
    metrics_path: /metrics
```

> 注意：`/metrics` 与 dashboard 共用同一 Web 服务端口，且需要鉴权。抓取时需提供凭据（可通过 `basic_auth` 字段或反向代理注入）。

## P2P visitor 状态

配了 P2P visitor 的客户端会把每个 visitor 的状态上报服务端：
客户端详情页的「P2P visitor」区显示协商中/直连（带往返时延）/
中继/失败徽章与上报时间；API 客户端对象的 `p2pVisitors`
字段是同一份数据（`read` key 可读）。客户端断线后状态清除，
不会显示过期的直连。状态含义与直连的隐私/计量边界见 P2P
直连隧道文档。

