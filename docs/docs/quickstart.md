---
sidebar_position: 3
title: 快速开始
---

# 快速开始

本文介绍如何在 5 分钟内完成 Orbien 的基础部署，将内网的 MySQL（端口 `3306`）暴露到公网服务器的 `6050` 端口。

## 前提条件

- 一台**公网服务器**（云主机、VPS 等），用于运行 `orbien-server`
- 一台**内网机器**，运行需要穿透的服务（本例为 MySQL）
- 在 [下载页面](download.mdx) 下载对应平台的二进制压缩包并解压

:::tip 图形界面
如果不习惯命令行操作，可以使用 [Orbien Desktop](download.mdx) 桌面客户端完成客户端配置。注意：桌面端内存占用较高，内存受限的环境建议使用 CLI。
:::

---

## 第一步：部署服务端

在**公网服务器**上创建配置文件 `orbien-server.toml`：

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"
```

启动服务端：

```shell
./orbien-server -c orbien-server.toml
```

确认控制台输出类似以下内容，说明服务端已就绪：

```
[INFO] orbien-server started, listening on 0.0.0.0:9527
```

:::tip 防火墙
确保公网服务器的安全组 / 防火墙已放行 `9527` 端口（TCP）；若开启了 Web 面板，同时放行 `8020`。
:::

---

## 第二步

如果觉得命令行 CLI 操作麻烦，可以使用 [Orbien Desktop](download.mdx) 桌面客户端。

```toml
# orbien.toml
server = "127.0.0.1:9527"

[[tunnels]]
name = "mysql"
protocol = "tcp"
service = "127.0.0.1:3306"
remotePort = 9000
```

启动客户端：

```shell
./orbien -c orbien.toml
```

## 客户端配置热更新（`--watch`）

改 `orbien.toml` 里的 `[[tunnels]]` 不用重启客户端：

```shell
./orbien -c orbien.toml --watch
```

客户端每 250 毫秒检查一次文件，内容稳定 300 毫秒后应用一次改动
（一次编辑保存只触发一次重载；写临时文件再重命名、截断重写、符号
链接替换都能识别）。每次应用只动改了的隧道：

- 新增：发 `NewTunnel` 注册，1 秒内可通；
- 删除：发 `CloseTunnel`，新连接立即拒绝，已建立的连接自己跑完；
- 修改：按同名重新注册。改动被服务端拒绝（比如端口已被占用）时，
  客户端会把旧定义重新注册回去，失败会记一条 `ERROR` 日志（桌面
  端的日志面板也能看到），等下一次文件改动再试；
- 没改的隧道不受影响：会话不断、不重连、不重新登录。

限制：只有 `[[tunnels]]` 能热更新，改服务端地址、token、传输设置等
仍需重启（日志会提示）；改同端口的隧道时，新旧监听切换之间有短暂
空隙，新连接会短暂被拒，已建立的不受影响；配置写错时本次重载整体
拒绝、正在跑的隧道保持不变，只记一条错误（不回显文件内容）。配置
文件里有登录 token，启动与每次重载都会检查权限，非 0600 时警告。

---

## 第三步：验证连接

在任意外网机器上，使用 MySQL 客户端连接公网服务器的 `6050` 端口：

```shell
mysql -h YOUR_SERVER_IP -P 6050 -u root -p
```

连接成功即说明穿透已生效。

---

## 常用配置示例

### 穿透 SSH

```toml
[[proxies]]
name = "ssh"
type = "tcp"
localIP   = "127.0.0.1"
localPort  = 22
remotePort = 6022
```

连接方式：

```shell
ssh -p 6022 user@YOUR_SERVER_IP
```

### 穿透 HTTP 服务

```toml
[[proxies]]
name       = "web"
type       = "http"
localIP    = "127.0.0.1"
localPort  = 8080
customDomains = ["example.com"]
```

> 需要服务端配置 `vhostHTTPPort = 80` 并将域名解析到公网服务器。

---

## 下一步

- [Docker 安装](docker.md)：推荐在生产环境中使用容器部署
- [代理类型](features/)：了解 TCP / UDP / HTTP / HTTPS 代理的详细配置
- [传输层](transport/)：选择适合网络环境的传输协议（QUIC / KCP / WebSocket）
