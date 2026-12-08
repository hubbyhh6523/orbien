---
sidebar_position: 5
sidebar_label: 桌面客户端
title: 桌面客户端
---

# 桌面客户端

## 配置文件

桌面端默认把配置放在平台标准配置目录，永不写到启动目录：

| 平台 | 默认位置 |
|---|---|
| Windows | `%APPDATA%\orbien\orbien.toml` |
| macOS | `~/Library/Application Support/com.orbien.desktop/orbien.toml` |
| Linux | `$XDG_CONFIG_HOME/orbien/orbien.toml`（未设时 `~/.config/orbien/orbien.toml`） |

配置文件里有登录 token 与隧道密码，保存时按仅属主可读写入：Unix 下文件 0600、
新建的配置目录 0700，原子写（临时文件 + rename）；Windows 下文件位于 `%APPDATA%`
用户目录内，继承的 ACL 本就只有本用户（及 SYSTEM/管理员）可读。UI 里的 token 与
密码字段以遮罩显示。

旧版本在 Windows 上会把配置写到启动目录下的 `.config\orbien\orbien.toml`
（`HOME` 未设置时的回落）；升级后首次启动会自动把旧位置的配置（连同 session
sidecar 文件）迁移到新位置，迁移失败时继续使用旧位置，不会丢配置。

## 服务端证书校验（Pinning）

桌面端默认验证服务端证书：新建配置时，配置页高级设置的 TLS 区会预填证书
Pin 存储路径（配置文件旁的 `tofu-store.txt`）。首次连接时客户端把服务端证书
的 SHA-256 指纹固定（pin）到该文件，之后证书变化即拒绝连接，防止中间人冒充
服务端。也可以改填可信 CA 证书走常规 CA 校验；两者都空且未开启“跳过证书
校验”时连接会被直接拒绝，配置页会显示警告条说明原因。关闭 TLS 时控制连接
（含 token）明文传输，配置页同样有警告；“跳过证书校验”接受任意证书，只应在
自己完全掌控的网络里开启。

服务端换证书后连接会被拒绝（日志会说明证书指纹不匹配）。确认是自己换的证书
后，在 TLS 区点“重置证书 Pin”删除已固定的指纹，下次连接重新固定。注意：
服务端未配置固定 `certFile`/`keyFile` 时每次重启都会生成新的自签证书，桌面端
每次都要重置 Pin——请给服务端配固定证书。相对路径的 Pin 存储按配置文件所在
目录解析，与证书/私钥/CA 路径规则一致。

## 服务端推送的隧道

服务端可以通过 Dashboard API 往已连接的客户端推送隧道（见 Dashboard
文档的「服务端推送隧道」），但桌面端默认不接受：在配置页的「服务端推送
隧道」面板打开「允许服务端推送隧道」开关（或在配置文件里手写
`allowServerTunnels = true`），并按需填写允许的本地目标 allow-list
（逗号分隔的 IP/CIDR，可带端口或端口范围，如 `127.0.0.1:3000-3999`；
留空表示只有 loopback）。allow-list 写错会在保存时直接报错并指出是哪一项，
不会被静默丢弃。开启后服务端就能往 allow-list 内的本地目标开隧道——持有
`read-write` dashboard key 的人都能用，请只在确实需要时开启并把名单收窄。

连接期间被推送的隧道会出现在隧道页底部的「服务端推送（只读）」列表里，
标明名称、协议与远程 → 本地地址；它不能在桌面端编辑或删除（删除走
dashboard 的隧道删除或 API），也不会被保存进配置文件。保存配置导致的
重启、断线重连都会让它消失，需要自动化那边重新推送。

## P2P 直连

隧道编辑的高级区可以把隧道标记为 P2P service 并填写
`secretKey`（遮罩显示；插件隧道不能标记）。配置页的「P2P
直连隧道」面板可改 STUN 服务器列表（留空禁用 STUN）、
`allowRelay` 与 `enableUdp`，并只读列出配置文件里已定义的
visitor——visitor 本身仍需手写 `[[p2p.visitors]]`，桌面保存
不会删除它们或 `timeoutSecs`。连接期间每个 visitor 的实时
状态（协商中/直连/中继/失败，直连带往返时延）显示在隧道页
底部的只读列表。细节见 P2P 直连隧道文档。

## 安装问题

### macOS 无法打开或提示已损坏


![desktop_mac_1.png](_img/desktop_mac_1.png)

下载的 `.app` / `.dmg` 可能被系统隔离，若无法打开，或提示应用已损坏，在终端执行：

```shell
xattr -cr "/Applications/Orbien Desktop.app"
open "/Applications/Orbien Desktop.app"
```

若安装路径不同，将上面路径换成实际 `.app` 位置后再执行。
