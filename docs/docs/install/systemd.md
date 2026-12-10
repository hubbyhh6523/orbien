---
sidebar_position: 1
sidebar_label: systemd
title: systemd 安装
---

# systemd 安装

在 Linux 上用 systemd 常驻运行 orbien 服务端与客户端。下面的 unit
按最小权限写：专用系统用户、只读系统目录、配置文件 0600。与
Docker 镜像的约定一致（配置 `/etc/orbien`、数据 `/var/lib/orbien`、
非 root 用户 `orbien`）。

## 准备

```shell
# 1. 二进制（路径按实际安装位置调整，下文以 /usr/local/bin 为例）
sudo install -m 0755 orbien-server /usr/local/bin/orbien-server
sudo install -m 0755 orbien /usr/local/bin/orbien

# 2. 专用系统用户与目录
sudo useradd --system --home-dir /var/lib/orbien --shell /usr/sbin/nologin orbien
sudo install -d -o root -g orbien -m 0750 /etc/orbien
sudo install -d -o orbien -g orbien -m 0700 /var/lib/orbien

# 3. 配置文件（内含 token/密码，必须 0600）
sudo install -o orbien -g orbien -m 0600 orbien-server.toml /etc/orbien/orbien-server.toml
sudo install -o orbien -g orbien -m 0600 orbien.toml /etc/orbien/orbien.toml
```

TLS 证书/私钥若放在 `/etc/orbien/certs/`，私钥同样 0600、属主
`orbien`；dashboard 的 `[dashboard.tls] keyFile` 权限过宽时启动会
打警告。

## 服务端 unit

`/etc/systemd/system/orbien-server.service`：

```ini
[Unit]
Description=orbien server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=orbien
Group=orbien
ExecStart=/usr/local/bin/orbien-server -c /etc/orbien/orbien-server.toml
Restart=on-failure
RestartSec=2s

# 硬化：进程只能写自己的数据目录
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
AmbientCapabilities=
StateDirectory=orbien
ConfigurationDirectory=orbien

[Install]
WantedBy=multi-user.target
```

:::caution 网关端口 80/443
HTTP/HTTPS 网关监听 80/443（`httpGwPort` / `httpsGwPort`）时，
非 root 进程需要 `CAP_NET_BIND_SERVICE`。只在这时把上面两行改成：

```ini
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

不要为了省事改成 root 运行。
:::

## 客户端 unit

`/etc/systemd/system/orbien-client.service`（`--watch` 让改配置
自动重载，不需要时去掉）：

```ini
[Unit]
Description=orbien client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=orbien
Group=orbien
ExecStart=/usr/local/bin/orbien -c /etc/orbien/orbien.toml --watch
Restart=on-failure
RestartSec=2s

NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
AmbientCapabilities=
StateDirectory=orbien
ConfigurationDirectory=orbien

[Install]
WantedBy=multi-user.target
```

客户端若要把隧道转发到本机服务，`ProtectHome=true` 不影响
loopback 连接；转发目标在 `/home` 下的文件服务则需要放宽，
优先改目标路径而不是关硬化。

## 启用与查看日志

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now orbien-server   # 或 orbien-client
sudo systemctl status orbien-server
journalctl -u orbien-server -f              # 实时日志
journalctl -u orbien-server --since today   # 当天日志
```

改配置后：客户端 `--watch` 自动重载；服务端配置可通过 dashboard
的 reload 接口热重载（`dashboard` 段含 `[dashboard.tls]` 的变更
需要 `sudo systemctl restart orbien-server`）。

### 可选：日志落盘（`[log]`）

默认只打 stdout，journald 收走即可。裸机排障需要文件时，在服务端
或客户端配置里加 `[log]` 段（`file` / `maxSizeMb` 默认 10 /
`maxFiles` 默认 5，含当前文件）：stdout 照常输出，文件另存一份纯
文本，按大小轮转（`file` → `file.1` → …，超限删最旧），总量上限
约 `maxSizeMb × maxFiles`。文件以 0600 创建（已有宽权限文件会被
收紧），新建的父目录 0700；相对路径按配置文件目录解析。级别仍由
`RUST_LOG` 控制，两个 sink 同级。启动时打不开日志文件会拒绝启动；
运行中写失败（磁盘满等）只丢文件里的行并限频往 stderr 提示，
stdout 与数据面不受影响。改 `[log]` 需要重启（服务端 reload 报告
归入 requiresRestart，客户端 `--watch` 只热更新 tunnels）；
`--check-config` 只校验、不会创建日志文件。

注意上面的 unit 有 `ProtectSystem=strict`：日志路径必须落在可写
目录里。给 unit 加 `LogsDirectory=orbien` 后可用
`file = "/var/log/orbien/orbien-server.log"`（目录由 systemd 以
服务用户创建），或把 `file` 指到已有的 `StateDirectory`
（`/var/lib/orbien/`）下；指到其他位置需另加 `ReadWritePaths=`，
否则启动会因打不开日志文件而失败——这是有意的，不会静默不落盘。
